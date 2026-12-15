use crate::{
    config::normalize_rule_code,
    rules::tiles::{is_terminal_or_honor, suit_of_face},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MeldKind {
    Chow,
    Pong,
    Kong,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExposedMeld {
    pub kind: MeldKind,
    /// Protocol action name (`chi`, `peng`, `gang`, `angang`, `jiagang`, `fang`, `fenggang`).
    pub action: String,
    /// Compact 34-tile face indices (`0..=33`).
    pub faces: Vec<usize>,
    pub concealed: bool,
}

impl ExposedMeld {
    pub fn is_valid_structure(&self, rule: &str) -> bool {
        let mut sorted = self.faces.clone();
        sorted.sort_unstable();
        if sorted.iter().any(|&f| f >= 34) {
            return false;
        }
        let norm_rule = normalize_rule_code(rule);
        match self.action.as_str() {
            "chi" => {
                sorted.len() == 3
                    && sorted[0] < 27
                    && sorted[0] % 9 <= 6
                    && sorted[1] == sorted[0] + 1
                    && sorted[2] == sorted[0] + 2
            }
            "peng" => sorted.len() == 3 && sorted[0] == sorted[1] && sorted[1] == sorted[2],
            "gang" | "angang" | "jiagang" => {
                sorted.len() == 4 && sorted.iter().all(|&f| f == sorted[0])
            }
            "fang" => norm_rule == "liaoning" && sorted == vec![31, 32, 33],
            "fenggang" => norm_rule == "liaoning" && sorted == vec![27, 28, 29, 30],
            _ => false,
        }
    }
}

/// Check whether `(concealed_faces, melds)` forms a legal winning hand under `rule`.
/// `concealed_faces` already includes the winning tile (14 - 3*M for 13-tile rules, 17 - 3*M for Taiwanese).
pub fn is_winning_hand(concealed_faces: &[usize], melds: &[ExposedMeld], rule: &str) -> bool {
    let norm = normalize_rule_code(rule);
    let target_sets = if norm == "taiwanese" { 5 } else { 4 };
    if melds.len() > target_sets {
        return false;
    }
    let expected_concealed_len = (target_sets - melds.len()) * 3 + 2;
    if concealed_faces.len() != expected_concealed_len {
        return false;
    }

    let mut total_counts = [0u8; 34];
    let mut concealed_counts = [0u8; 34];
    for &f in concealed_faces {
        if f >= 34 {
            return false;
        }
        total_counts[f] += 1;
        concealed_counts[f] += 1;
        if total_counts[f] > 4 {
            return false;
        }
    }
    for m in melds {
        if !m.is_valid_structure(norm) {
            return false;
        }
        for &f in &m.faces {
            total_counts[f] += 1;
            if total_counts[f] > 4 {
                return false;
            }
        }
    }

    if norm == "liaoning" {
        let mut suits_mask = 0u8;
        let mut has_yao = false;
        for (face, &cnt) in total_counts.iter().enumerate() {
            if cnt == 0 {
                continue;
            }
            if let Some(s) = suit_of_face(face) {
                suits_mask |= 1 << s;
            }
            if is_terminal_or_honor(face) {
                has_yao = true;
            }
        }
        // Liaoning requires all 3 numbered suits (万/条/饼) AND at least one terminal/honor (1/9/字).
        if suits_mask != 0b111 || !has_yao {
            return false;
        }
    }

    // Closed special shapes:
    if melds.is_empty() {
        if norm == "dazhong" && is_seven_distinct_pairs(&concealed_counts) {
            return true;
        }
        if norm == "riichi"
            && (is_seven_distinct_pairs(&concealed_counts) || is_kokushi_musou(&concealed_counts))
        {
            return true;
        }
    }

    let needed_groups = target_sets - melds.len();
    let exposed_has_triplet = melds
        .iter()
        .any(|m| matches!(m.kind, MeldKind::Pong | MeldKind::Kong));

    for pair_face in 0..34 {
        if concealed_counts[pair_face] < 2 {
            continue;
        }
        concealed_counts[pair_face] -= 2;
        let needs_triplet = norm == "liaoning" && pair_face < 31 && !exposed_has_triplet;
        let ok = can_form_groups(&mut concealed_counts, needed_groups, needs_triplet);
        concealed_counts[pair_face] += 2;
        if ok {
            return true;
        }
    }

    false
}

pub fn is_seven_distinct_pairs(counts: &[u8; 34]) -> bool {
    let mut pairs = 0usize;
    for &c in counts {
        if c == 2 {
            pairs += 1;
        } else if c != 0 {
            return false;
        }
    }
    pairs == 7
}

pub fn is_kokushi_musou(counts: &[u8; 34]) -> bool {
    const ORPHANS: [usize; 13] = [0, 8, 9, 17, 18, 26, 27, 28, 29, 30, 31, 32, 33];
    let mut total = 0u8;
    let mut has_pair = false;
    for (face, &c) in counts.iter().enumerate() {
        if ORPHANS.contains(&face) {
            if c == 0 || c > 2 {
                return false;
            }
            if c == 2 {
                has_pair = true;
            }
            total += c;
        } else if c != 0 {
            return false;
        }
    }
    total == 14 && has_pair
}

fn can_form_groups(counts: &mut [u8; 34], remaining: usize, needs_triplet: bool) -> bool {
    if remaining == 0 {
        return !needs_triplet && counts.iter().all(|&c| c == 0);
    }
    let Some(first) = counts.iter().position(|&c| c > 0) else {
        return false;
    };

    if counts[first] >= 3 {
        counts[first] -= 3;
        if can_form_groups(counts, remaining - 1, false) {
            counts[first] += 3;
            return true;
        }
        counts[first] += 3;
    }

    if first < 27 && first % 9 <= 6 && counts[first + 1] > 0 && counts[first + 2] > 0 {
        counts[first] -= 1;
        counts[first + 1] -= 1;
        counts[first + 2] -= 1;
        if can_form_groups(counts, remaining - 1, needs_triplet) {
            counts[first] += 1;
            counts[first + 1] += 1;
            counts[first + 2] += 1;
            return true;
        }
        counts[first] += 1;
        counts[first + 1] += 1;
        counts[first + 2] += 1;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn liaoning_enforces_three_suits_yao_and_triplet_or_dragon_pair() {
        // Missing bamboo suit -> invalid in Liaoning, valid in Dazhong
        let two_suits = vec![0, 1, 2, 3, 4, 5, 18, 18, 18, 24, 25, 26, 27, 27];
        assert!(!is_winning_hand(&two_suits, &[], "liaoning"));
        assert!(is_winning_hand(&two_suits, &[], "dazhong"));

        // 3 suits + terminal + triplet -> valid in Liaoning
        let valid_ln = vec![0, 1, 2, 9, 10, 11, 18, 18, 18, 24, 25, 26, 27, 27];
        assert!(is_winning_hand(&valid_ln, &[], "liaoning"));

        // All chows + non-dragon pair -> invalid in Liaoning; with Red Dragon (31) pair -> valid!
        let all_chows_wind_pair = vec![0, 1, 2, 9, 10, 11, 18, 19, 20, 24, 25, 26, 27, 27];
        assert!(!is_winning_hand(&all_chows_wind_pair, &[], "liaoning"));
        let all_chows_dragon_pair = vec![0, 1, 2, 9, 10, 11, 18, 19, 20, 24, 25, 26, 31, 31];
        assert!(is_winning_hand(&all_chows_dragon_pair, &[], "liaoning"));
    }

    #[test]
    fn taiwanese_requires_17_tile_five_sets_and_pair() {
        let valid_tw = vec![0, 1, 2, 3, 4, 5, 9, 10, 11, 18, 19, 20, 27, 27, 27, 31, 31];
        assert!(is_winning_hand(&valid_tw, &[], "taiwanese"));
        assert!(!is_winning_hand(&valid_tw[..14], &[], "taiwanese"));
    }
}
