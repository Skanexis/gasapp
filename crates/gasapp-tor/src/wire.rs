// SPDX-License-Identifier: Apache-2.0

//! Сокеты до узлов Tor — свои, а не Arti.
//!
//! Весь Tor телефона идёт одним-двумя TCP-соединениями до охранного узла (или
//! моста), и Arti открывает их с настройками по умолчанию. Отсюда две
//! задержки, которых не видно в самом Tor.
//!
//! # ⚡ Алгоритм Нейгла
//!
//! Ядро телефона придерживает короткий хвост данных, пока не подтверждено
//! отправленное раньше: рассчитано на набор текста в терминале. А запрос через
//! Tor — это несколько ячеек по полкилобайта: первые уходят сразу, последняя
//! ждёт круга до узла. Круг до узла на мобильной сети — 50–150 мс, и платил
//! его почти каждый запрос с телом: сообщение, квитанция, подтверждение.
//! Здесь он выключен (`TCP_NODELAY`), как и на всех остальных соединениях
//! приложения.
//!
//! # ⚡ Мёртвое соединение
//!
//! Wi-Fi сменился мобильной сетью — старое TCP-соединение мертво, но ядро об
//! этом не знает: узел просто молчит. Смена сети выбрасывала цепочки, а
//! соединение, поверх которого Arti строит новые, оставалось прежним, и
//! постройки уходили в пустоту до таймаута — вплоть до перезапуска всего Tor.
//! [`Wire::cut`] обрывает такие соединения сразу: Arti видит обрыв и открывает
//! новое по новой сети — это десятые доли секунды.
//!
//! Бывает и без смены сети: сигнал пропал на секунды, соединение умерло, а
//! телефон об этом не сказал. Здесь видно, приходит ли от узлов хоть
//! что-нибудь ([`Wire::silent_since`]): живой узел шлёт и сам по себе
//! (заполнение канала), поэтому полная тишина после запроса — мёртвая линия,
//! а не медленная цепочка.
//!
//! 🔐 Выбор узлов, шифрование и проверка их ключей — целиком в Arti: здесь
//! только байты между ним и ядром.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::task::AtomicWaker;
use tokio::net::TcpStream;
use tor_rtcompat::{NetStreamListener, NetStreamProvider, StreamOps};

/// Сколько после обрыва не начинать новых цепочек ([`Wire::settle`]): Arti
/// замечает обрыв и закрывает старые за миллисекунды.
const SETTLE: Duration = Duration::from_millis(25);

/// Открывает соединения до узлов Tor и помнит их, чтобы оборвать разом.
#[derive(Clone, Default)]
pub(crate) struct Wire {
    open: Arc<Mutex<Vec<Weak<Line>>>>,
    /// Когда от какого-нибудь узла последний раз что-то пришло.
    heard: Arc<Mutex<Option<Instant>>>,
    /// Когда соединения последний раз обрывали.
    last_cut: Arc<Mutex<Option<Instant>>>,
}

/// Состояние одного соединения.
#[derive(Default)]
struct Line {
    cut: AtomicBool,
    reader: AtomicWaker,
    writer: AtomicWaker,
    heard: Arc<Mutex<Option<Instant>>>,
}

impl Line {
    /// Оборвать: ждущие чтение и запись просыпаются с ошибкой.
    fn cut(&self) {
        self.cut.store(true, Ordering::Release);
        self.reader.wake();
        self.writer.wake();
    }

    fn alive(&self) -> io::Result<()> {
        if self.cut.load(Ordering::Acquire) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
}

impl Wire {
    /// Обрывает все открытые соединения до узлов: сеть сменилась, и они
    /// мертвы. Arti откроет новые с первой же цепочкой. Не ждёт. Возвращает,
    /// сколько их было.
    pub(crate) fn cut(&self) -> usize {
        let lines = self
            .open
            .lock()
            .map(|mut open| std::mem::take(&mut *open))
            .unwrap_or_default();
        let cut = lines
            .iter()
            .filter_map(Weak::upgrade)
            .map(|line| line.cut())
            .count();
        if cut > 0 {
            if let Ok(mut last) = self.last_cut.lock() {
                *last = Some(Instant::now());
            }
        }
        cut
    }

    /// То же, если с момента `since` их ещё не обрывали: тишину одной линии
    /// замечают все запросы на ней сразу, и второй обрыв достался бы уже
    /// новой. Возвращает, оборваны ли.
    pub(crate) fn cut_once(&self, since: Instant) -> bool {
        let first = self.last_cut.lock().is_ok_and(|mut last| {
            let first = last.is_none_or(|at| at < since);
            if first {
                *last = Some(Instant::now());
            }
            first
        });
        if first {
            self.cut();
        }
        first
    }

    /// Ждёт, пока Arti закроет цепочки оборванных соединений: начатая раньше
    /// новая попала бы на умирающее. Обычно — ничего не ждёт.
    pub(crate) async fn settle(&self) {
        let last = self.last_cut.lock().ok().and_then(|last| *last);
        let left = last.map_or(Duration::ZERO, |at| SETTLE.saturating_sub(at.elapsed()));
        if !left.is_zero() {
            tokio::time::sleep(left).await;
        }
    }

    /// Не приходило ли от узлов ничего с момента `since`.
    pub(crate) fn silent_since(&self, since: Instant) -> bool {
        self.heard
            .lock()
            .is_ok_and(|heard| heard.is_none_or(|at| at < since))
    }

    fn adopt(&self, socket: TcpStream) -> WireStream {
        // Не вышло — соединение годится и так.
        let _ = socket.set_nodelay(true);
        let line = Arc::new(Line {
            heard: Arc::clone(&self.heard),
            ..Line::default()
        });
        if let Ok(mut open) = self.open.lock() {
            // Закрытые — прочь: список не растёт за сеанс.
            open.retain(|line| line.strong_count() > 0);
            open.push(Arc::downgrade(&line));
        }
        WireStream { socket, line }
    }
}

#[async_trait::async_trait]
impl NetStreamProvider<SocketAddr> for Wire {
    type Stream = WireStream;
    type Listener = NoListener;
    type ConnectOptions = tor_rtcompat::TcpConnectOptions;
    type ListenOptions = tor_rtcompat::TcpListenOptions;

    async fn connect(
        &self,
        address: &SocketAddr,
        _options: &Self::ConnectOptions,
    ) -> io::Result<WireStream> {
        Ok(self.adopt(TcpStream::connect(address).await?))
    }

    /// Клиент Tor никого не слушает.
    async fn listen(
        &self,
        _address: &SocketAddr,
        _options: &Self::ListenOptions,
    ) -> io::Result<NoListener> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Слушателя у клиента не бывает: [`Wire`] его не открывает.
pub(crate) enum NoListener {}

impl NetStreamListener<SocketAddr> for NoListener {
    type Stream = WireStream;
    type Incoming = futures::stream::Pending<io::Result<(WireStream, SocketAddr)>>;

    fn incoming(self) -> Self::Incoming {
        match self {}
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        match *self {}
    }
}

/// Соединение до узла Tor.
pub(crate) struct WireStream {
    socket: TcpStream,
    line: Arc<Line>,
}

impl StreamOps for WireStream {}

impl futures::io::AsyncRead for WireStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Сначала — кого будить, потом — не оборвано ли: иначе обрыв между
        // ними остался бы незамеченным.
        this.line.reader.register(cx.waker());
        this.line.alive()?;
        let mut into = tokio::io::ReadBuf::new(buffer);
        match tokio::io::AsyncRead::poll_read(Pin::new(&mut this.socket), cx, &mut into) {
            Poll::Ready(Ok(())) => {
                let size = into.filled().len();
                if size > 0 {
                    if let Ok(mut heard) = this.line.heard.lock() {
                        *heard = Some(Instant::now());
                    }
                }
                Poll::Ready(Ok(size))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl futures::io::AsyncWrite for WireStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.line.writer.register(cx.waker());
        this.line.alive()?;
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut this.socket), cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.line.writer.register(cx.waker());
        this.line.alive()?;
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut this.socket), cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.get_mut().socket), cx)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use futures::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    async fn connected(wire: &Wire) -> (WireStream, TcpStream) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("порт");
        let address = listener.local_addr().expect("адрес");
        let options = tor_rtcompat::TcpConnectOptions::default();
        let (ours, theirs) = tokio::join!(wire.connect(&address, &options), listener.accept());
        (ours.expect("соединение"), theirs.expect("приём").0)
    }

    /// ⚡ Хвост запроса не ждёт подтверждения предыдущего куска.
    #[tokio::test]
    async fn a_line_does_not_hold_back_short_writes() {
        let (line, _peer) = connected(&Wire::default()).await;
        assert!(line.socket.nodelay().expect("настройка"));
    }

    #[tokio::test]
    async fn bytes_go_both_ways() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut line, mut peer) = connected(&Wire::default()).await;
        futures::AsyncWriteExt::write_all(&mut line, b"cell")
            .await
            .expect("запись");
        let mut got = [0_u8; 4];
        peer.read_exact(&mut got).await.expect("чтение");
        assert_eq!(&got, b"cell");
        peer.write_all(b"back").await.expect("ответ");
        futures::AsyncReadExt::read_exact(&mut line, &mut got)
            .await
            .expect("чтение ответа");
        assert_eq!(&got, b"back");
    }

    /// ⚡ Обрыв будит того, кто ждёт молчащий узел, — сразу, а не по таймауту;
    /// соединения, открытые после, он не трогает.
    #[tokio::test]
    async fn a_cut_wakes_a_reader_of_a_silent_line() {
        let wire = Wire::default();
        let (mut line, _peer) = connected(&wire).await;
        let waiting = tokio::spawn(async move {
            let mut byte = [0_u8; 1];
            let read = line.read(&mut byte).await.map_err(|error| error.kind());
            let written = line.write(b"x").await.map_err(|error| error.kind());
            (read, written)
        });
        tokio::task::yield_now().await;
        assert_eq!(wire.cut(), 1);
        let (read, written) = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("не разбудили")
            .expect("задача");
        assert_eq!(read, Err(io::ErrorKind::ConnectionAborted));
        assert_eq!(written, Err(io::ErrorKind::ConnectionAborted));

        let (mut fresh, _peer) = connected(&wire).await;
        assert_eq!(fresh.write(b"x").await.expect("новое соединение живо"), 1);
        assert_eq!(wire.cut(), 1);
        assert_eq!(wire.cut(), 0, "оборванные не считаются дважды");
    }

    /// Тишина линии считается от последнего байта любого узла.
    #[tokio::test]
    async fn silence_is_counted_from_the_last_byte() {
        use tokio::io::AsyncWriteExt as _;
        let wire = Wire::default();
        let began = Instant::now();
        assert!(wire.silent_since(began), "ещё никто ничего не слал");
        let (mut line, mut peer) = connected(&wire).await;
        futures::AsyncWriteExt::write_all(&mut line, b"request")
            .await
            .expect("запрос");
        assert!(wire.silent_since(began), "своё — не в счёт");

        peer.write_all(b"cell").await.expect("ячейка");
        let mut got = [0_u8; 4];
        futures::AsyncReadExt::read_exact(&mut line, &mut got)
            .await
            .expect("чтение");
        assert!(!wire.silent_since(began));
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(wire.silent_since(Instant::now()));
    }

    /// После обрыва новые цепочки ждут мгновение; без него — ничего.
    #[tokio::test]
    async fn new_circuits_wait_for_the_old_ones_to_close() {
        let wire = Wire::default();
        assert_eq!(wire.cut(), 0);
        let began = Instant::now();
        wire.settle().await;
        assert!(began.elapsed() < SETTLE, "обрывать было нечего");

        let (_line, _peer) = connected(&wire).await;
        assert_eq!(wire.cut(), 1);
        let began = Instant::now();
        wire.settle().await;
        assert!(began.elapsed() >= SETTLE.saturating_sub(Duration::from_millis(5)));
        let began = Instant::now();
        wire.settle().await;
        assert!(began.elapsed() < SETTLE);
    }

    /// Мёртвую линию замечают все запросы на ней — обрывает её первый, а новой
    /// остальные не трогают.
    #[tokio::test]
    async fn a_dead_line_is_cut_by_the_first_who_notices() {
        let wire = Wire::default();
        let (_line, _peer) = connected(&wire).await;
        let asked = Instant::now();
        assert!(wire.cut_once(asked));
        let (mut fresh, _peer) = connected(&wire).await;
        assert!(!wire.cut_once(asked), "второй — уже о прежней");
        assert_eq!(fresh.write(b"x").await.expect("новая линия жива"), 1);
        assert!(wire.cut_once(Instant::now()), "а эта — новая беда");
    }

    /// Закрытые соединения не копятся.
    #[tokio::test]
    async fn closed_lines_are_forgotten() {
        let wire = Wire::default();
        for _ in 0..5 {
            drop(connected(&wire).await);
        }
        let (_line, _peer) = connected(&wire).await;
        assert_eq!(wire.open.lock().expect("список").len(), 1);
    }
}
