//! Извлечение нативных иконок .exe на Windows (Win32 Shell32 + GDI) в компактные PNG data URL
//! без внешних зависимостей.

#[cfg(target_os = "windows")]
mod win_icons {
    use std::ffi::OsStr;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;

    #[repr(C)]
    struct ShFileInfoW {
        h_icon: *mut core::ffi::c_void,
        i_icon: i32,
        dw_attributes: u32,
        sz_display_name: [u16; 260],
        sz_type_name: [u16; 80],
    }

    #[repr(C)]
    struct IconInfo {
        f_icon: i32,
        x_hotspot: u32,
        y_hotspot: u32,
        hbm_mask: *mut core::ffi::c_void,
        hbm_color: *mut core::ffi::c_void,
    }

    #[repr(C)]
    struct Bitmap {
        bm_type: i32,
        bm_width: i32,
        bm_height: i32,
        bm_width_bytes: i32,
        bm_planes: u16,
        bm_bits_pixel: u16,
        bm_bits: *mut core::ffi::c_void,
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    struct RgbQuad {
        blue: u8,
        green: u8,
        red: u8,
        reserved: u8,
    }

    #[repr(C)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [RgbQuad; 1],
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHGetFileInfoW(
            psz_path: *const u16,
            dw_file_attributes: u32,
            psfi: *mut ShFileInfoW,
            cb_file_info: u32,
            u_flags: u32,
        ) -> usize;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetIconInfo(h_icon: *mut core::ffi::c_void, p_icon_info: *mut IconInfo) -> i32;
        fn DestroyIcon(h_icon: *mut core::ffi::c_void) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn DeleteDC(hdc: *mut core::ffi::c_void) -> i32;
        fn DeleteObject(ho: *mut core::ffi::c_void) -> i32;
        fn GetObjectW(
            h: *mut core::ffi::c_void,
            c: i32,
            pv: *mut core::ffi::c_void,
        ) -> i32;
        fn GetDIBits(
            hdc: *mut core::ffi::c_void,
            hbm: *mut core::ffi::c_void,
            start: u32,
            c_lines: u32,
            lpv_bits: *mut core::ffi::c_void,
            lpbmi: *mut BitmapInfo,
            usage: u32,
        ) -> i32;
    }

    const SHGFI_ICON: u32 = 0x0000_0100;
    const SHGFI_LARGEICON: u32 = 0x0000_0000;
    const BI_RGB: u32 = 0;
    const DIB_RGB_COLORS: u32 = 0;

    fn crc32(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    fn adler32(data: &[u8]) -> u32 {
        let mut a: u32 = 1;
        let mut b: u32 = 0;
        for &byte in data {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }

    fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(data);
        let mut crc_input = Vec::with_capacity(4 + data.len());
        crc_input.extend_from_slice(chunk_type);
        crc_input.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
    }

    /// Кодирует RGBA-буфер (обычно 32x32 = 4 КБ) в валидный PNG без внешних крейтов.
    fn encode_png_rgba(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
        let mut raw = Vec::with_capacity((width as usize * 4 + 1) * height as usize);
        for y in 0..height as usize {
            raw.push(0); // filter type: None
            let start = y * width as usize * 4;
            let end = start + width as usize * 4;
            raw.extend_from_slice(&rgba[start..end]);
        }

        // zlib stream с stored DEFLATE блоком (без сжатия, мгновенное кодирование)
        let mut zlib = Vec::with_capacity(raw.len() + 32);
        zlib.push(0x78);
        zlib.push(0x01);
        let mut offset = 0usize;
        while offset < raw.len() {
            let chunk_len = (raw.len() - offset).min(65535);
            let is_final = offset + chunk_len >= raw.len();
            zlib.push(if is_final { 0x01 } else { 0x00 });
            let len_u16 = chunk_len as u16;
            zlib.extend_from_slice(&len_u16.to_le_bytes());
            zlib.extend_from_slice(&(!len_u16).to_le_bytes());
            zlib.extend_from_slice(&raw[offset..offset + chunk_len]);
            offset += chunk_len;
        }
        zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

        let mut png = Vec::with_capacity(zlib.len() + 64);
        png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.push(8); // bit depth
        ihdr.push(6); // color type RGBA
        ihdr.push(0); // compression
        ihdr.push(0); // filter
        ihdr.push(0); // interlace
        write_png_chunk(&mut png, b"IHDR", &ihdr);
        write_png_chunk(&mut png, b"IDAT", &zlib);
        write_png_chunk(&mut png, b"IEND", &[]);
        png
    }

    fn base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
        let mut i = 0;
        while i < input.len() {
            let b0 = input[i] as u32;
            let b1 = if i + 1 < input.len() { input[i + 1] as u32 } else { 0 };
            let b2 = if i + 2 < input.len() { input[i + 2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            if i + 1 < input.len() {
                out.push(TABLE[((n >> 6) & 63) as usize] as char);
            } else {
                out.push('=');
            }
            if i + 2 < input.len() {
                out.push(TABLE[(n & 63) as usize] as char);
            } else {
                out.push('=');
            }
            i += 3;
        }
        out
    }

    pub fn extract_icon_data_url(path: &str) -> Option<String> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return None;
        }

        let wide: Vec<u16> = OsStr::new(trimmed)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        unsafe {
            let mut shfi: ShFileInfoW = zeroed();
            let res = SHGetFileInfoW(
                wide.as_ptr(),
                0,
                &mut shfi,
                size_of::<ShFileInfoW>() as u32,
                SHGFI_ICON | SHGFI_LARGEICON,
            );
            if res == 0 || shfi.h_icon.is_null() {
                return None;
            }
            let h_icon = shfi.h_icon;

            let mut info: IconInfo = zeroed();
            if GetIconInfo(h_icon, &mut info) == 0 {
                DestroyIcon(h_icon);
                return None;
            }

            let hbm_target = if !info.hbm_color.is_null() {
                info.hbm_color
            } else {
                info.hbm_mask
            };
            if hbm_target.is_null() {
                if !info.hbm_mask.is_null() {
                    DeleteObject(info.hbm_mask);
                }
                DestroyIcon(h_icon);
                return None;
            }

            let mut bm: Bitmap = zeroed();
            if GetObjectW(
                hbm_target,
                size_of::<Bitmap>() as i32,
                &mut bm as *mut _ as *mut _,
            ) == 0
                || bm.bm_width <= 0
                || bm.bm_height <= 0
                || bm.bm_width > 128
                || bm.bm_height > 128
            {
                if !info.hbm_color.is_null() {
                    DeleteObject(info.hbm_color);
                }
                if !info.hbm_mask.is_null() {
                    DeleteObject(info.hbm_mask);
                }
                DestroyIcon(h_icon);
                return None;
            }

            let width = bm.bm_width as u32;
            let height = bm.bm_height as u32;
            let pixel_bytes = (width as usize) * (height as usize) * 4;
            let mut bgra = vec![0u8; pixel_bytes];

            let mut bmi = BitmapInfo {
                bmi_header: BitmapInfoHeader {
                    bi_size: size_of::<BitmapInfoHeader>() as u32,
                    bi_width: width as i32,
                    bi_height: -(height as i32), // top-down
                    bi_planes: 1,
                    bi_bit_count: 32,
                    bi_compression: BI_RGB,
                    bi_size_image: pixel_bytes as u32,
                    bi_x_pels_per_meter: 0,
                    bi_y_pels_per_meter: 0,
                    bi_clr_used: 0,
                    bi_clr_important: 0,
                },
                bmi_colors: [RgbQuad {
                    blue: 0,
                    green: 0,
                    red: 0,
                    reserved: 0,
                }],
            };

            let hdc = CreateCompatibleDC(null_mut());
            let mut got_bits = 0;
            if !hdc.is_null() {
                got_bits = GetDIBits(
                    hdc,
                    hbm_target,
                    0,
                    height,
                    bgra.as_mut_ptr() as *mut _,
                    &mut bmi,
                    DIB_RGB_COLORS,
                );
            }

            // Проверяем, задан ли альфа-канал (у старых иконок он весь 0, прозрачность в hbm_mask)
            let has_alpha = bgra.chunks_exact(4).any(|px| px[3] != 0);
            let mut mask_bgra: Option<Vec<u8>> = None;
            if !has_alpha && !hdc.is_null() && !info.hbm_mask.is_null() && !info.hbm_color.is_null() {
                let mut m = vec![0u8; pixel_bytes];
                let ok_mask = GetDIBits(
                    hdc,
                    info.hbm_mask,
                    0,
                    height,
                    m.as_mut_ptr() as *mut _,
                    &mut bmi,
                    DIB_RGB_COLORS,
                );
                if ok_mask != 0 {
                    mask_bgra = Some(m);
                }
            }

            if !hdc.is_null() {
                DeleteDC(hdc);
            }
            if !info.hbm_color.is_null() {
                DeleteObject(info.hbm_color);
            }
            if !info.hbm_mask.is_null() {
                DeleteObject(info.hbm_mask);
            }
            DestroyIcon(h_icon);

            if got_bits == 0 {
                return None;
            }

            let mut rgba = vec![0u8; pixel_bytes];
            for (i, px) in bgra.chunks_exact(4).enumerate() {
                let dst = i * 4;
                rgba[dst] = px[2]; // R
                rgba[dst + 1] = px[1]; // G
                rgba[dst + 2] = px[0]; // B
                rgba[dst + 3] = if has_alpha {
                    px[3]
                } else if let Some(ref m) = mask_bgra {
                    // В маске 0 = непрозрачно, 255 = прозрачно
                    if m[dst] == 0 { 255 } else { 0 }
                } else {
                    255
                };
            }

            let png = encode_png_rgba(width, height, &rgba);
            Some(format!("data:image/png;base64,{}", base64_encode(&png)))
        }
    }
}

pub fn extract_icon_data_url(path: &str) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        win_icons::extract_icon_data_url(path)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
        None
    }
}
