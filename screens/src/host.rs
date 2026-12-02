//! A host render target, so a screen can be looked at without a panel.
//!
//! Records every pixel and writes a PGM, which every image viewer opens and
//! which diffs usefully in git-lfs-free form. Only compiled with the `std`
//! feature; the device never sees it.

use embedded_graphics::{
    pixelcolor::{Gray2, GrayColor},
    prelude::*,
};

pub struct Canvas {
    pub width: u32,
    pub height: u32,
    /// One byte per pixel, 0..=3 as the panel's gray levels.
    pub pixels: Vec<u8>,
}

impl Canvas {
    pub fn new(width: u32, height: u32) -> Self {
        Self { width, height, pixels: vec![3; (width * height) as usize] }
    }

    /// PGM, scaled to 0..255 so a viewer shows it the way the panel will.
    pub fn to_pgm(&self) -> Vec<u8> {
        let mut out = format!("P5\n{} {}\n255\n", self.width, self.height).into_bytes();
        out.extend(self.pixels.iter().map(|&v| match v {
            0 => 0u8,
            1 => 85,
            2 => 170,
            _ => 255,
        }));
        out
    }

    /// How many pixels are inked. A screen that drew nothing is a bug that a
    /// human eye catches instantly and an automated test otherwise misses.
    pub fn inked(&self) -> usize {
        self.pixels.iter().filter(|&&v| v < 2).count()
    }
}

impl OriginDimensions for Canvas {
    fn size(&self) -> Size {
        Size::new(self.width, self.height)
    }
}

impl DrawTarget for Canvas {
    type Color = Gray2;
    type Error = core::convert::Infallible;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<Self::Color>>,
    {
        for Pixel(p, c) in pixels {
            if p.x >= 0 && p.y >= 0 && (p.x as u32) < self.width && (p.y as u32) < self.height {
                self.pixels[(p.y as u32 * self.width + p.x as u32) as usize] = c.luma();
            }
        }
        Ok(())
    }
}
