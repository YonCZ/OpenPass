use crate::error::{Error, Result};

pub(crate) fn validate_bounded(data: &[u8], max_depth: usize, max_items: usize) -> Result<()> {
    let mut cursor = 0usize;
    let mut items = 0usize;
    read_item(data, &mut cursor, max_depth, max_items, &mut items)?;
    if cursor != data.len() {
        return Err(Error::Malformed);
    }
    Ok(())
}

fn read_item(
    data: &[u8],
    cursor: &mut usize,
    depth: usize,
    max_items: usize,
    items: &mut usize,
) -> Result<()> {
    if depth == 0 {
        return Err(Error::Malformed);
    }
    *items = items.checked_add(1).ok_or(Error::LimitExceeded)?;
    if *items > max_items {
        return Err(Error::LimitExceeded);
    }
    let (major, argument) = read_head(data, cursor)?;
    match major {
        0 | 1 => Ok(()),
        2 | 3 => {
            let length = usize::try_from(argument).map_err(|_| Error::LimitExceeded)?;
            take_bytes(data, cursor, length)
        }
        4 => {
            let length = usize::try_from(argument).map_err(|_| Error::LimitExceeded)?;
            let remaining = data.len().saturating_sub(*cursor);
            if length > remaining {
                return Err(Error::LimitExceeded);
            }
            for _ in 0..length {
                read_item(data, cursor, depth - 1, max_items, items)?;
            }
            Ok(())
        }
        5 => {
            let length = usize::try_from(argument).map_err(|_| Error::LimitExceeded)?;
            let remaining = data.len().saturating_sub(*cursor);
            if length > remaining / 2 {
                return Err(Error::LimitExceeded);
            }
            for _ in 0..length {
                read_item(data, cursor, depth - 1, max_items, items)?;
                read_item(data, cursor, depth - 1, max_items, items)?;
            }
            Ok(())
        }
        6 => Err(Error::Malformed),
        7 => match argument {
            20..=22 => Ok(()),
            _ => Err(Error::Malformed),
        },
        _ => Err(Error::Malformed),
    }
}

fn read_head(data: &[u8], cursor: &mut usize) -> Result<(u8, u64)> {
    let first = *data.get(*cursor).ok_or(Error::Malformed)?;
    *cursor += 1;
    let major = first >> 5;
    let minor = first & 0x1f;
    let argument = match minor {
        0..=23 => u64::from(minor),
        24 => u64::from(take_byte(data, cursor)?),
        25 => u64::from(u16::from_be_bytes(take_array(data, cursor)?)),
        26 => u64::from(u32::from_be_bytes(take_array(data, cursor)?)),
        27 => u64::from_be_bytes(take_array(data, cursor)?),
        _ => return Err(Error::Malformed),
    };
    Ok((major, argument))
}

fn take_byte(data: &[u8], cursor: &mut usize) -> Result<u8> {
    let value = *data.get(*cursor).ok_or(Error::Malformed)?;
    *cursor += 1;
    Ok(value)
}

fn take_array<const N: usize>(data: &[u8], cursor: &mut usize) -> Result<[u8; N]> {
    let end = cursor.checked_add(N).ok_or(Error::LimitExceeded)?;
    let slice = data.get(*cursor..end).ok_or(Error::Malformed)?;
    *cursor = end;
    slice.try_into().map_err(|_| Error::Malformed)
}

fn take_bytes(data: &[u8], cursor: &mut usize, length: usize) -> Result<()> {
    let end = cursor.checked_add(length).ok_or(Error::LimitExceeded)?;
    if end > data.len() {
        return Err(Error::Malformed);
    }
    *cursor = end;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_truncated_and_indefinite_items() {
        assert!(validate_bounded(&[0x7f], 8, 100).is_err());
        assert!(validate_bounded(&[0x9f], 8, 100).is_err());
        assert!(validate_bounded(&[0x82, 0x01], 8, 100).is_err());
        assert!(validate_bounded(&[0x5a, 0xff, 0xff, 0xff, 0xff], 8, 100).is_err());
        assert!(validate_bounded(&[0x01, 0x02], 8, 100).is_err());
        assert!(validate_bounded(&[0x81, 0x01], 8, 100).is_ok());
    }
}
