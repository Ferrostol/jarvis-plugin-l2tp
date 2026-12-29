//! Виртуальный интерфейс TUN: сюда система отдаёт трафик для туннеля.
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;

/// Пути устройства: обычный Linux и Android.
pub const DEVICES: [&str; 2] = ["dev/net/tun", "dev/tun"];

pub struct Tun {
    file: File,
    pub name: String,
}

#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: i16,
    pad: [u8; 22],
}

impl Tun {
    /// Интерфейс и его маршруты исчезают сами, когда дескриптор закрыт.
    pub fn open() -> Result<Tun, String> {
        let file = DEVICES
            .iter()
            .find_map(|p| OpenOptions::new().read(true).write(true).custom_flags(libc::O_NONBLOCK).open(format!("/{p}")).ok())
            .ok_or("Не удалось открыть TUN: нужны root и поддержка TUN в ядре.")?;
        let mut req = IfReq { name: [0; 16], flags: 0x0001 | 0x1000, pad: [0; 22] }; // IFF_TUN | IFF_NO_PI
        req.name[..7].copy_from_slice(b"l2tpn%d");
        // SAFETY: TUNSETIFF читает и пишет struct ifreq; структура того же размера и живёт весь вызов.
        if unsafe { libc::ioctl(file.as_raw_fd(), 0x400454ca_u32 as _, &mut req) } < 0 {
            return Err(format!("Не удалось создать интерфейс TUN: {}.", std::io::Error::last_os_error()));
        }
        let name = String::from_utf8_lossy(req.name.split(|b| *b == 0).next().unwrap_or_default()).into_owned();
        Ok(Tun { file, name })
    }
    pub fn fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
    pub fn read(&mut self, buf: &mut [u8]) -> Option<usize> {
        self.file.read(buf).ok().filter(|n| *n > 0)
    }
    pub fn write(&mut self, packet: &[u8]) {
        // Переполненная очередь равна потере пакета в сети.
        let _ = self.file.write(packet);
    }
}
