//! `embedded-hal` 1.0 over the Baochip-1x, so the panel driver runs unchanged: the SPIM2
//! block through `bao1x-hal`'s `Spim`, and the IOX GPIOs through the HAL service.
//!
//! A user process under Xous maps the SPIM2 registers and a DMA buffer in IFRAM itself, but
//! the IOX block belongs to the HAL service (`bao1x-hal-service`), so every pin is set and
//! read with a blocking scalar message to it. That costs a context switch per DC toggle,
//! which a panel update pays a few hundred times: well under the panel's own times.
//!
//! The pins: the SPI lines on port C, alternate function 2 (`SPIM_CLK_B[2]`,
//! `SPIM_SD0_B[2]`, `SPIM_CSN0_B[2]`), the rest plain GPIOs on port B. To use other pins,
//! change the constants below; the SPI lines must be pads of one SPIM block, with the
//! alternate function that selects it.

use core::convert::Infallible;
use std::time::Duration;

use bao1x_api::{
    HalOpcode, IoSetup, IoxDir, IoxDriveStrength, IoxEnable, IoxFunction, IoxHal, IoxPort,
    IoxValue, PeriphId, SpimChannel, SERVER_NAME_BAO1X_HAL,
};
use bao1x_hal::udma::{Spim, SpimClkPha, SpimClkPol, SpimCmd, SpimCs, SpimEventGen, SpimWaitType};
use embedded_hal::{
    delay::DelayNs,
    digital::{ErrorType as PinErrorType, InputPin, OutputPin},
    spi::{ErrorKind, ErrorType as SpiErrorType, Operation, SpiDevice},
};

/// The port of the SPI lines.
pub const SPI_PORT: IoxPort = IoxPort::PC;
/// PC0, `SPIM_CLK_B[2]`: the HAT's CLK.
pub const SPI_CLK: u8 = 0;
/// PC1, `SPIM_SD0_B[2]`: the HAT's DIN.
pub const SPI_DATA: u8 = 1;
/// PC3, `SPIM_CSN0_B[2]`: the HAT's CS.
pub const SPI_CS: u8 = 3;
/// The port of the GPIOs: DC, RST, BUSY and the two buttons.
pub const GPIO_PORT: IoxPort = IoxPort::PB;
/// PB3: low = command, high = data.
pub const DC: u8 = 3;
/// PB4: the panel's reset, active low.
pub const RST: u8 = 4;
/// PB5: high while the panel works.
pub const BUSY: u8 = 5;
/// PB1: the left button, to ground.
pub const LEFT: u8 = 1;
/// PB2: the right button, to ground.
pub const RIGHT: u8 = 2;

/// What the SPIM block divides to make SCK: half the peripheral clock, 50 MHz (the value
/// xous-core's own display code passes).
const SPIM_INPUT_HZ: u32 = bao1x_api::PERCLK / 2;
/// SPI clock cycles between CS asserting and the first bit, and between the last bit and
/// CS releasing: the values xous-core's graphics server uses.
const CS_SETUP_CYCLES: u8 = 3;
const CS_HOLD_CYCLES: u8 = 2;
/// The DMA buffer: one bit-plane of the panel (280 × 480 / 8 = 16 800 bytes), the largest
/// write the driver makes, so every write is one DMA transfer.
const TX_BUF_BYTES: usize = (epd_3in7::WIDTH * epd_3in7::HEIGHT / 8) as usize;

/// A write failed. The SPIM reports nothing, so only unsupported operations fail: the HAT
/// has no MISO line, and the driver never reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpiError {
    /// More than one write in a transaction: CS framing cannot be honoured
    /// with the API available at this kernel revision. See `transaction`.
    MultiWriteUnsupported,
    ReadUnsupported,
}

impl embedded_hal::spi::Error for SpiError {
    fn kind(&self) -> ErrorKind {
        ErrorKind::Other
    }
}

/// SPIM2 with chip select 0, as an `embedded-hal` SPI device: one transaction is one CS
/// cycle, with each write a DMA transfer inside it.
pub struct Spim2 {
    spim: Spim,
    /// SCK as an integer divider of the input clock makes it, for the log.
    pub sck_hz: u32,
}

impl Spim2 {
    /// Sets up the three SPI pins (outputs on alternate function 2, 4 mA, CS with a
    /// pull-up), turns the SPIM2 clock on and takes the block: mode 0, SCK near `spi_hz`, as
    /// close as the divider allows.
    pub fn new(spi_hz: u32) -> Result<Self, String> {
        let iox = IoxHal::new();
        for (pin, pullup) in [(SPI_CLK, false), (SPI_DATA, false), (SPI_CS, true)] {
            iox.setup_pin(
                SPI_PORT,
                pin,
                Some(IoxDir::Output),
                Some(IoxFunction::AF2),
                None,
                pullup.then_some(IoxEnable::Enable),
                Some(IoxEnable::Enable),
                Some(IoxDriveStrength::Drive4mA),
            );
        }
        udma_clock_on(PeriphId::from(SpimChannel::Channel2))?;
        // SAFETY: the SPIM2 clock is on (just above), and the block is never dropped.
        let spim = unsafe {
            Spim::new(
                SpimChannel::Channel2,
                spi_hz,
                SPIM_INPUT_HZ,
                SpimClkPol::LeadingEdgeRise,
                SpimClkPha::CaptureOnLeading,
                SpimCs::Cs0,
                CS_SETUP_CYCLES,
                CS_HOLD_CYCLES,
                None,
                TX_BUF_BYTES,
                0,
                None,
                None,
            )
        }
        .ok_or_else(|| "no IFRAM for the SPIM2 DMA buffer".to_string())?;
        Ok(Spim2 {
            spim,
            sck_hz: SPIM_INPUT_HZ / (SPIM_INPUT_HZ / spi_hz).max(1),
        })
    }

    fn wait_idle(&mut self) {
        self.spim.tx_data_await(true);
    }
}

impl SpiErrorType for Spim2 {
    type Error = SpiError;
}

impl SpiDevice<u8> for Spim2 {
    /// Write-only, and ONE write per transaction.
    ///
    /// Diverges from the upstream shim, which framed a whole transaction
    /// between explicit `StartXfer`/`EndXfer` commands. That used
    /// `Spim::send_cmd_list`, which is **private in bao1x-hal at the revision
    /// this board's kernel is built from** (v0.10.0) and public only in the
    /// newer revision the upstream bench targets. Rather than move this
    /// board to another kernel for one method, the chip select is framed by
    /// `tx_data_async`'s own `use_cs` flag.
    ///
    /// The cost is that CS is asserted and released around each write
    /// instead of around the transaction. For this driver that is not a
    /// difference: it only ever calls `spi.write(&[command])` and
    /// `spi.write(data)`, which are single-operation transactions, so the
    /// framing is identical.
    ///
    /// A multi-write transaction would NOT be identical — CS would drop
    /// between the writes, which is exactly what `SpiDevice::transaction`
    /// promises not to do. So it is refused rather than quietly mis-framed:
    /// if some future driver needs it, that is a real port of this shim, not
    /// a surprise at runtime.
    fn transaction(&mut self, operations: &mut [Operation<'_, u8>]) -> Result<(), SpiError> {
        let writes = operations
            .iter()
            .filter(|op| matches!(op, Operation::Write(data) if !data.is_empty()))
            .count();
        for operation in operations.iter() {
            match operation {
                Operation::Write(_) | Operation::DelayNs(_) => {}
                Operation::Read(_) | Operation::Transfer(_, _) | Operation::TransferInPlace(_) => {
                    return Err(SpiError::ReadUnsupported);
                }
            }
        }
        if writes > 1 {
            return Err(SpiError::MultiWriteUnsupported);
        }

        self.wait_idle();
        for operation in operations.iter_mut() {
            match operation {
                Operation::Write(data) => {
                    if !data.is_empty() {
                        // `true`: let the block assert CS around this transfer.
                        self.spim.tx_data_async(data, true, false);
                        self.wait_idle();
                    }
                }
                Operation::DelayNs(ns) => Delay.delay_ns(*ns),
                Operation::Read(_) | Operation::Transfer(_, _) | Operation::TransferInPlace(_) => {}
            }
        }
        Ok(())
    }
}

/// Turns a UDMA peripheral's clock on through the HAL service (what xous-core's
/// `bao1x_hal_service::UdmaGlobal` does, without the rest of that crate).
fn udma_clock_on(peripheral: PeriphId) -> Result<(), String> {
    let xns = xous_names::XousNames::new().map_err(|e| format!("xous-names: {e:?}"))?;
    let conn = xns
        .request_connection_blocking(SERVER_NAME_BAO1X_HAL)
        .map_err(|e| format!("HAL service: {e:?}"))?;
    xous::send_message(
        conn,
        xous::Message::new_blocking_scalar(
            HalOpcode::ConfigureUdmaClock as usize,
            peripheral as u32 as usize,
            1,
            0,
            0,
        ),
    )
    .map_err(|e| format!("UDMA clock: {e:?}"))?;
    Ok(())
}

/// A GPIO driven through the HAL service.
pub struct Output {
    iox: IoxHal,
    port: IoxPort,
    pin: u8,
}

impl Output {
    /// Sets the pin to `high`, then makes it an output.
    pub fn new(port: IoxPort, pin: u8, high: bool) -> Self {
        let iox = IoxHal::new();
        iox.set_gpio_pin_value(port, pin, level(high));
        iox.setup_pin(
            port,
            pin,
            Some(IoxDir::Output),
            Some(IoxFunction::Gpio),
            None,
            None,
            Some(IoxEnable::Enable),
            Some(IoxDriveStrength::Drive4mA),
        );
        Output { iox, port, pin }
    }
}

impl PinErrorType for Output {
    type Error = Infallible;
}

impl OutputPin for Output {
    fn set_low(&mut self) -> Result<(), Infallible> {
        self.iox
            .set_gpio_pin_value(self.port, self.pin, IoxValue::Low);
        Ok(())
    }

    fn set_high(&mut self) -> Result<(), Infallible> {
        self.iox
            .set_gpio_pin_value(self.port, self.pin, IoxValue::High);
        Ok(())
    }
}

/// A GPIO read through the HAL service.
pub struct Input {
    iox: IoxHal,
    port: IoxPort,
    pin: u8,
}

impl Input {
    /// Makes the pin an input with a Schmitt trigger, and a pull-up if `pullup`.
    pub fn new(port: IoxPort, pin: u8, pullup: bool) -> Self {
        let iox = IoxHal::new();
        setup_input(&iox, port, pin, pullup);
        Input { iox, port, pin }
    }
}

impl PinErrorType for Input {
    type Error = Infallible;
}

impl InputPin for Input {
    fn is_high(&mut self) -> Result<bool, Infallible> {
        Ok(is_high(self.iox.get_gpio_pin_value(self.port, self.pin)))
    }

    fn is_low(&mut self) -> Result<bool, Infallible> {
        Ok(!is_high(self.iox.get_gpio_pin_value(self.port, self.pin)))
    }
}

/// Makes `pin` an input with a Schmitt trigger, and a pull-up if `pullup`.
pub fn setup_input(iox: &IoxHal, port: IoxPort, pin: u8, pullup: bool) {
    iox.setup_pin(
        port,
        pin,
        Some(IoxDir::Input),
        Some(IoxFunction::Gpio),
        Some(IoxEnable::Enable),
        Some(if pullup {
            IoxEnable::Enable
        } else {
            IoxEnable::Disable
        }),
        None,
        None,
    );
}

fn level(high: bool) -> IoxValue {
    if high {
        IoxValue::High
    } else {
        IoxValue::Low
    }
}

fn is_high(value: IoxValue) -> bool {
    match value {
        IoxValue::High => true,
        IoxValue::Low => false,
    }
}

/// Delays through the ticktimer, which counts milliseconds: anything shorter sleeps 1 ms.
/// The panel driver only asks for milliseconds.
#[derive(Clone, Copy, Default)]
pub struct Delay;

impl DelayNs for Delay {
    fn delay_ns(&mut self, ns: u32) {
        let ms = u64::from(ns).div_ceil(1_000_000).max(1);
        std::thread::sleep(Duration::from_millis(ms));
    }
}
