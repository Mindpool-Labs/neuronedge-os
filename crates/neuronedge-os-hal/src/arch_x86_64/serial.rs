//! COM1 polling console for the boot CPU.
use core::fmt;
use x86_64::instructions::port::Port;
const COM: u16 = 0x3f8;
pub(super) fn input(port: u16) -> u8 {
    #[allow(unsafe_code)]
    // SAFETY: Internal callers select only CPL0 UART or PIT status ports.
    unsafe {
        Port::new(port).read()
    }
}
pub(super) fn output(port: u16, value: u8) {
    #[allow(unsafe_code)]
    // SAFETY: Only the boot CPU programs the UART, PIT channel 2 and reset port.
    unsafe {
        Port::new(port).write(value)
    }
}
/// Bounded byte writer.
pub struct SerialWriter;
impl SerialWriter {
    /// Poll the receive register only when COM1 reports a byte.
    pub fn read_byte(&mut self) -> Option<u8> {
        (input(COM + 5) & 1 != 0).then(|| input(COM))
    }
    /// Configure 115200 baud, 8N1 with interrupts disabled.
    pub fn init() -> Self {
        for (reg, val) in [
            (1, 0),
            (3, 0x80),
            (0, 1),
            (1, 0),
            (3, 3),
            (2, 0xc7),
            (4, 0x0b),
        ] {
            output(COM + reg, val)
        }
        Self
    }
}
impl fmt::Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            if !(0..65536).any(|_| input(COM + 5) & 32 != 0) {
                return Err(fmt::Error);
            }
            output(COM, byte)
        }
        Ok(())
    }
}
