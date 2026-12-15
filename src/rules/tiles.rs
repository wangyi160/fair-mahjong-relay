use crate::config::normalize_rule_code;

pub const ENCRYPTED_TILE_COUNT: usize = 136;
pub const CLASSIC_INITIAL_HAND_SIZE: usize = 13;
pub const TAIWANESE_INITIAL_HAND_SIZE: usize = 16;

/// Japanese Riichi dead wall (王牌): last 14 tiles of the 136-tile wall (`122..=135`).
pub const RIICHI_DEAD_WALL: usize = 14;
pub const RIICHI_LIVE_WALL_END: usize = ENCRYPTED_TILE_COUNT - RIICHI_DEAD_WALL; // 122
pub const RIICHI_BAOPAI_OFFSET: usize = 4; // pos 126
pub const RIICHI_URA_OFFSET: usize = 9; // pos 131

pub fn initial_hand_size_for_rule(rule: &str) -> usize {
    if normalize_rule_code(rule) == "taiwanese" {
        TAIWANESE_INITIAL_HAND_SIZE
    } else {
        CLASSIC_INITIAL_HAND_SIZE
    }
}

pub fn is_riichi_dead_wall_pos(pos: usize) -> bool {
    (RIICHI_LIVE_WALL_END..ENCRYPTED_TILE_COUNT).contains(&pos)
}

pub fn riichi_baopai_pos(kan_count: usize) -> usize {
    RIICHI_LIVE_WALL_END + RIICHI_BAOPAI_OFFSET + kan_count
}

pub fn riichi_ura_pos(kan_count: usize) -> usize {
    RIICHI_LIVE_WALL_END + RIICHI_URA_OFFSET + kan_count
}

/// Physical encrypted tile number `0..135` -> compact 34-kind face index `0..33`:
/// - `0..=8`:   Characters 1..9 (万)
/// - `9..=17`:  Bamboo 1..9 (条)
/// - `18..=26`: Dots 1..9 (饼)
/// - `27..=30`: Winds East, South, West, North (东南西北)
/// - `31..=33`: Dragons Red, Green, White (中发白)
pub fn tile_num_to_face(num: usize) -> Option<usize> {
    if num >= ENCRYPTED_TILE_COUNT {
        return None;
    }
    if num < 108 {
        let suit = num / 36;
        let rank = (num % 36) / 4;
        Some(suit * 9 + rank)
    } else {
        Some(27 + (num - 108) / 4)
    }
}

/// Physical encrypted tile number `0..135` -> `majiang-core` tile code (`m1..m9`, `s1..s9`, `p1..p9`, `z1..z7`).
/// Note: Flash honors `27..33` are `东南西北中发白`, whereas `majiang-core` `z1..z7` are `东南西北白発中`.
pub fn encrypted_num_to_majiang_code(num: usize) -> Option<String> {
    let face = tile_num_to_face(num)?;
    Some(face_to_majiang_code(face))
}

pub fn face_to_majiang_code(face: usize) -> String {
    if face < 9 {
        format!("m{}", face + 1)
    } else if face < 18 {
        format!("s{}", face - 9 + 1)
    } else if face < 27 {
        format!("p{}", face - 18 + 1)
    } else {
        match face {
            27 => "z1".to_string(), // East
            28 => "z2".to_string(), // South
            29 => "z3".to_string(), // West
            30 => "z4".to_string(), // North
            31 => "z7".to_string(), // Red (中)
            32 => "z6".to_string(), // Green (发)
            _ => "z5".to_string(),  // White (白)
        }
    }
}

pub fn is_terminal_or_honor(face: usize) -> bool {
    if face >= 27 {
        return true;
    }
    let rank = face % 9;
    rank == 0 || rank == 8
}

pub fn suit_of_face(face: usize) -> Option<usize> {
    if face < 27 {
        Some(face / 9)
    } else {
        None
    }
}
