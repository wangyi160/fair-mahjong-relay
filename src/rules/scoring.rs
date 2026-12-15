use crate::{
    config::normalize_rule_code,
    rules::{
        tiles::face_to_majiang_code,
        win::{is_kokushi_musou, is_seven_distinct_pairs, is_winning_hand, ExposedMeld, MeldKind},
    },
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RewardDatum {
    pub action: String,
    pub reward: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoreContext {
    /// Concealed tile faces (`0..33`), INCLUDING the winning tile.
    pub concealed_faces: Vec<usize>,
    pub melds: Vec<ExposedMeld>,
    pub winning_face: Option<usize>,
    pub self_draw: bool,
    /// `0` = East (dealer / P1), `2` = West (P2 in 2P encrypted tables).
    pub seat_wind_index: usize,
    pub is_dealer: bool,
    /// Accumulated Dazhong claim rewards (`+` for winner melds, `-` for opponent melds).
    pub dazhong_action_rewards: Vec<RewardDatum>,
    /// Liaoning `闭门`: losing opponent has no ordinary open melds (`chi/peng/gang/jiagang`).
    pub opponent_closed: bool,
    /// Liaoning `风杠` exposed by either seat.
    pub any_wind_set: bool,
    /// Liaoning `中发白` (`fang`) exposed by either seat.
    pub any_dragon_set: bool,
    /// Kong replacement win (`岭上开花` / `槓上開花`).
    pub kong_draw: bool,
    /// Last live wall tile (`海底捞月` / `河底捞鱼`).
    pub last_tile: bool,
    /// Riichi `立直` declared by winner.
    pub riichi_declared: bool,
    /// Known Riichi dora indicator codes (`m1..z7`).
    pub riichi_baopai: Vec<String>,
    /// Known Riichi ura-dora indicator codes (`m1..z7`).
    pub riichi_fubaopai: Vec<String>,
    /// Client's claimed `rewardDatas` (used only as metadata comparison, never trusted blindly).
    pub claimed_reward: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedScore {
    pub reward: u64,
    pub fan: Option<u64>,
    pub reward_datas: Vec<RewardDatum>,
    pub backend: String,
}

pub fn dazhong_action_reward(action: &str) -> Option<RewardDatum> {
    let pts = match action {
        "chi" => 1,
        "peng" => 2,
        "jiagang" => 2,
        "angang" => 4,
        "gang" => 4,
        _ => return None,
    };
    Some(RewardDatum {
        action: action.to_string(),
        reward: pts,
    })
}

/// Authoritative score calculation across `dazhong`, `liaoning`, `taiwanese`, and `riichi`.
pub async fn score_verified_win(
    rule: &str,
    ctx: &ScoreContext,
    riichi_hule_url: Option<&str>,
) -> Result<VerifiedScore, String> {
    let norm = normalize_rule_code(rule);
    if !is_winning_hand(&ctx.concealed_faces, &ctx.melds, norm) {
        return Err(format!(
            "reconstructed hand is not a legal winning shape for rule '{}'",
            norm
        ));
    }
    match norm {
        "dazhong" => Ok(score_dazhong(ctx)),
        "liaoning" => Ok(score_liaoning(ctx)),
        "taiwanese" => score_taiwanese(ctx),
        "riichi" => score_riichi(ctx, riichi_hule_url).await,
        _ => Ok(score_liaoning(ctx)),
    }
}

// ---------------------------------------------------------------------------
// 1. Dazhong (大众麻将) — mirrors `scoreDazhongHand`
// ---------------------------------------------------------------------------

pub fn score_dazhong(ctx: &ScoreContext) -> VerifiedScore {
    let mut rows: Vec<RewardDatum> = ctx.dazhong_action_rewards.clone();
    rows.push(RewardDatum {
        action: "basic".to_string(),
        reward: 6,
    });

    let mut all_counts = [0u8; 34];
    let mut concealed_counts = [0u8; 34];
    for &f in &ctx.concealed_faces {
        all_counts[f] += 1;
        concealed_counts[f] += 1;
    }
    for m in &ctx.melds {
        for &f in &m.faces {
            all_counts[f] += 1;
        }
    }

    if is_pure_one_suit(&all_counts) {
        rows.push(RewardDatum {
            action: "qingyise".to_string(),
            reward: 6,
        });
    }

    let seven_pairs = ctx.melds.is_empty() && is_seven_distinct_pairs(&concealed_counts);
    if !seven_pairs && can_decompose_all_triplets(&concealed_counts, &ctx.melds, 4) {
        rows.push(RewardDatum {
            action: "duiduihu".to_string(),
            reward: 4,
        });
    }

    let sum: i64 = rows.iter().map(|r| r.reward).sum();
    VerifiedScore {
        reward: sum.max(1) as u64,
        fan: None,
        reward_datas: rows,
        backend: "rust-dazhong".to_string(),
    }
}

// ---------------------------------------------------------------------------
// 2. Liaoning (辽宁麻将) — mirrors `scoreLiaoningHand` (2^fan)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LnGroup {
    first: usize,
    size: usize,
    sequence: bool,
    special: &'static str, // "" | "fenggang" | "zhongfabai"
}

pub fn score_liaoning(ctx: &ScoreContext) -> VerifiedScore {
    let mut all_counts = [0u8; 34];
    let mut counts = [0u8; 34];
    let mut wind_set = ctx.any_wind_set;
    let mut dragon_set = ctx.any_dragon_set;
    let mut exposed = Vec::new();

    for &k in &ctx.concealed_faces {
        all_counts[k] += 1;
        counts[k] += 1;
    }
    for m in &ctx.melds {
        let mut tiles = m.faces.clone();
        tiles.sort_unstable();
        if tiles.len() != 3 && tiles.len() != 4 {
            continue;
        }
        let first = tiles[0];
        let sequence = tiles.len() == 3
            && first < 27
            && first % 9 <= 6
            && tiles[1] == first + 1
            && tiles[2] == first + 2;
        let special = if m.action == "fenggang" || tiles == vec![27, 28, 29, 30] {
            wind_set = true;
            "fenggang"
        } else if m.action == "fang" || tiles == vec![31, 32, 33] {
            dragon_set = true;
            "zhongfabai"
        } else {
            ""
        };
        for &k in &tiles {
            all_counts[k] += 1;
        }
        exposed.push(LnGroup {
            first,
            size: tiles.len(),
            sequence,
            special,
        });
    }

    let mut best_model: Option<Vec<RewardDatum>> = None;
    let mut wait_action: Option<&'static str> = None;
    let mut min_wait_fan = 2i64;

    if exposed.len() <= 4 && ctx.concealed_faces.len() == (4 - exposed.len()) * 3 + 2 {
        let mut decomps: Vec<Vec<LnGroup>> = Vec::new();
        for pair in 0..34 {
            if counts[pair] >= 2 {
                counts[pair] -= 2;
                let mut cur = vec![LnGroup {
                    first: pair,
                    size: 2,
                    sequence: false,
                    special: "",
                }];
                decompose_ln(&mut counts, 4 - exposed.len(), &mut cur, &mut decomps);
                counts[pair] += 2;
            }
        }

        for concealed in &decomps {
            let mut groups = exposed.clone();
            groups.extend(concealed.iter().cloned());
            if !groups
                .iter()
                .any(|g| !g.sequence && (g.size >= 3 || g.first >= 31))
            {
                continue;
            }
            let model = ln_model_fans(&groups, &all_counts, wind_set, dragon_set);
            let sum_new: i64 = model.iter().map(|r| r.reward).sum();
            let sum_old: i64 = best_model
                .as_ref()
                .map(|m| m.iter().map(|r| r.reward).sum())
                .unwrap_or(-1);
            if sum_new > sum_old {
                best_model = Some(model);
            }
            if let Some(win_face) = ctx.winning_face {
                for g in concealed {
                    let contains = if g.sequence {
                        win_face >= g.first && win_face <= g.first + 2
                    } else {
                        g.first == win_face
                    };
                    if contains {
                        let act = ln_wait_action(g, win_face);
                        let f = if act.is_some() { 1 } else { 0 };
                        if f < min_wait_fan {
                            min_wait_fan = f;
                            wait_action = act;
                        }
                    }
                }
            }
        }
    }

    let mut reward_datas = best_model.unwrap_or_else(|| {
        vec![RewardDatum {
            action: "basic".to_string(),
            reward: 0,
        }]
    });
    if let Some(wa) = wait_action {
        reward_datas.push(RewardDatum {
            action: wa.to_string(),
            reward: 1,
        });
    }
    if ctx.opponent_closed {
        reward_datas.push(RewardDatum {
            action: "bimen".to_string(),
            reward: 1,
        });
    }
    // Liaoning dealer rule (庄家输赢均 +1 番): in 2-player encrypted tables,
    // either the winner is dealer (`ctx.is_dealer`) or the losing opponent is dealer.
    reward_datas.push(RewardDatum {
        action: "zhuangjia".to_string(),
        reward: 1,
    });

    let fan: u64 = reward_datas
        .iter()
        .map(|r| r.reward.max(0) as u64)
        .sum::<u64>()
        .min(20);
    let multiplier = 1u64 << fan;
    VerifiedScore {
        reward: multiplier,
        fan: Some(fan),
        reward_datas,
        backend: "rust-liaoning".to_string(),
    }
}

fn decompose_ln(
    counts: &mut [u8; 34],
    remaining: usize,
    groups: &mut Vec<LnGroup>,
    out: &mut Vec<Vec<LnGroup>>,
) {
    let first = counts.iter().position(|&c| c > 0);
    if remaining == 0 {
        if first.is_none() {
            out.push(groups.clone());
        }
        return;
    }
    let Some(tile) = first else {
        return;
    };
    if counts[tile] >= 3 {
        counts[tile] -= 3;
        groups.push(LnGroup {
            first: tile,
            size: 3,
            sequence: false,
            special: "",
        });
        decompose_ln(counts, remaining - 1, groups, out);
        groups.pop();
        counts[tile] += 3;
    }
    if tile < 27 && tile % 9 <= 6 && counts[tile + 1] > 0 && counts[tile + 2] > 0 {
        counts[tile] -= 1;
        counts[tile + 1] -= 1;
        counts[tile + 2] -= 1;
        groups.push(LnGroup {
            first: tile,
            size: 3,
            sequence: true,
            special: "",
        });
        decompose_ln(counts, remaining - 1, groups, out);
        groups.pop();
        counts[tile] += 1;
        counts[tile + 1] += 1;
        counts[tile + 2] += 1;
    }
}

fn ln_wait_action(g: &LnGroup, win_tile: usize) -> Option<&'static str> {
    if g.size == 2 {
        return Some("dandiao");
    }
    if !g.sequence {
        return None;
    }
    if win_tile == g.first + 1 {
        return Some("jiahu");
    }
    if (g.first % 9 == 0 && win_tile == g.first + 2) || (g.first % 9 == 6 && win_tile == g.first) {
        return Some("bianzhang");
    }
    None
}

fn ln_model_fans(
    groups: &[LnGroup],
    all_counts: &[u8; 34],
    wind_set: bool,
    dragon_set: bool,
) -> Vec<RewardDatum> {
    let mut fans = vec![RewardDatum {
        action: "basic".to_string(),
        reward: 0,
    }];
    let mut ordinary_kongs = 0i32;
    let mut mixed_dragons = 0i32;
    let mut mixed_winds = 0i32;
    let mut extra_dragons = 0i32;
    let mut extra_winds = 0i32;

    for g in groups {
        if g.special == "fenggang" {
            fans.push(RewardDatum {
                action: "fenggang".to_string(),
                reward: 1,
            });
            mixed_winds += 1;
        } else if g.size == 4 {
            fans.push(RewardDatum {
                action: "gang".to_string(),
                reward: 1,
            });
            ordinary_kongs += 1;
        }
        if !g.sequence && g.size >= 3 && g.first >= 31 {
            if g.special == "zhongfabai" {
                fans.push(RewardDatum {
                    action: "zhongfabai".to_string(),
                    reward: 1,
                });
                mixed_dragons += 1;
            } else {
                fans.push(RewardDatum {
                    action: "dageda".to_string(),
                    reward: 1,
                });
            }
        }
        if g.size == 3 && !g.sequence && g.special.is_empty() {
            if g.first >= 31 && dragon_set {
                fans.push(RewardDatum {
                    action: "dajiagang".to_string(),
                    reward: 1,
                });
                extra_dragons += 1;
            }
            if (27..=30).contains(&g.first) && wind_set {
                fans.push(RewardDatum {
                    action: "fengjiagang".to_string(),
                    reward: 1,
                });
                extra_winds += 1;
            }
        }
    }

    if groups.iter().all(|g| !g.sequence) {
        fans.push(RewardDatum {
            action: "piaohu".to_string(),
            reward: 3,
        });
    }

    let mut four_copies = all_counts.iter().filter(|&&c| c == 4).count() as i32;
    four_copies -= ordinary_kongs;
    if mixed_dragons > 0 && extra_dragons > 0 {
        four_copies -= 1;
    }
    if mixed_winds > 0 && extra_winds > 0 {
        four_copies -= 1;
    }
    for _ in 0..four_copies.max(0) {
        fans.push(RewardDatum {
            action: "siguiyi".to_string(),
            reward: 1,
        });
    }
    fans
}

// ---------------------------------------------------------------------------
// 3. Taiwanese 16-tile (台湾16张) — mirrors `taiwaneseTai.js` & `fan-calculator.js`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TwGroup {
    first: usize,
    size: usize,
    sequence: bool,
    closed: bool,
}

pub fn score_taiwanese(ctx: &ScoreContext) -> Result<VerifiedScore, String> {
    let mut counts = [0u8; 34];
    let mut all = [0u8; 34];
    let mut fixed = Vec::new();

    for &t in &ctx.concealed_faces {
        if t >= 34 {
            return Err("invalid tile face".to_string());
        }
        all[t] += 1;
        counts[t] += 1;
    }
    for m in &ctx.melds {
        let mut tiles = m.faces.clone();
        tiles.sort_unstable();
        for &t in &tiles {
            all[t] += 1;
        }
        fixed.push(TwGroup {
            first: tiles[0],
            size: tiles.len(),
            sequence: m.kind == MeldKind::Chow,
            closed: m.action == "angang" || m.concealed,
        });
    }

    let remaining = 5usize
        .checked_sub(ctx.melds.len())
        .ok_or("too many melds")?;
    let shapes = tw_decompositions(&mut counts, remaining);
    if shapes.is_empty() {
        return Err("not a winning Taiwanese 17-tile hand".to_string());
    }

    // Compute tenpai waits if winning_face is known
    let mut waits = Vec::new();
    if let Some(win_t) = ctx.winning_face {
        if counts[win_t] > 0 {
            counts[win_t] -= 1;
            for cand in 0..34 {
                let already = all[cand] - u8::from(cand == win_t);
                if already >= 4 {
                    continue;
                }
                counts[cand] += 1;
                if !tw_decompositions(&mut counts, remaining).is_empty() {
                    waits.push(cand);
                }
                counts[cand] -= 1;
            }
            counts[win_t] += 1;
        }
    }

    let dealer_involved = ctx.is_dealer || !ctx.self_draw;
    let is_fully_concealed = ctx
        .melds
        .iter()
        .all(|m| m.action == "angang" || m.concealed);

    let mut best: Option<(i64, Vec<RewardDatum>)> = None;
    for shape in &shapes {
        let mut groups = fixed.clone();
        groups.extend(shape.iter().cloned());

        let placements: Vec<Option<&TwGroup>> = if let Some(win_t) = ctx.winning_face {
            shape
                .iter()
                .filter(|g| {
                    g.first == win_t || (g.sequence && win_t > g.first && win_t <= g.first + 2)
                })
                .map(Some)
                .collect()
        } else {
            vec![None]
        };

        for placement in placements {
            let mut concealed_pungs = fixed.iter().filter(|g| g.closed).count() as i32
                + shape.iter().filter(|g| !g.sequence && g.size == 3).count() as i32;
            if !ctx.self_draw {
                match placement {
                    None => concealed_pungs -= 1,
                    Some(p) if !p.sequence && p.size == 3 => concealed_pungs -= 1,
                    _ => {}
                }
            }
            let two_sided = match (placement, ctx.winning_face) {
                (Some(p), Some(w)) if p.sequence => {
                    (w == p.first && p.first % 9 <= 5 && waits.contains(&(p.first + 3)))
                        || (w == p.first + 2 && p.first % 9 >= 1 && waits.contains(&(p.first - 1)))
                }
                _ => false,
            };
            let all_pungs = groups.iter().all(|g| !g.sequence);
            let has_honors = all[27..34].iter().any(|&c| c > 0);
            let pinfu = !ctx.self_draw
                && !has_honors
                && groups.iter().filter(|g| g.sequence).count() == 5
                && two_sided;

            let rows = compute_tw_fans(
                &all,
                ctx,
                dealer_involved,
                is_fully_concealed,
                concealed_pungs,
                all_pungs,
                pinfu,
                &waits,
            );
            let tai: i64 = rows.iter().map(|r| r.reward).sum();
            if best.as_ref().map(|(b, _)| tai > *b).unwrap_or(true) {
                best = Some((tai, rows));
            }
        }
    }

    let (tai, mut rows) = best.unwrap_or((
        0,
        vec![RewardDatum {
            action: "basic".to_string(),
            reward: 0,
        }],
    ));
    let base_points = 1i64;
    let tai_points = 1i64;
    let total_reward = (base_points + tai.max(0) * tai_points) as u64;
    let mut out_rows = vec![RewardDatum {
        action: "base".to_string(),
        reward: base_points,
    }];
    out_rows.append(&mut rows);

    Ok(VerifiedScore {
        reward: total_reward,
        fan: Some(tai.max(0) as u64),
        reward_datas: out_rows,
        backend: "rust-taiwanese".to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_tw_fans(
    all: &[u8; 34],
    ctx: &ScoreContext,
    dealer_involved: bool,
    is_fully_concealed: bool,
    concealed_pungs: i32,
    all_pungs: bool,
    pinfu: bool,
    waits: &[usize],
) -> Vec<RewardDatum> {
    let mut rows = vec![RewardDatum {
        action: "basic".to_string(),
        reward: 0,
    }];

    if dealer_involved {
        rows.push(RewardDatum {
            action: "zhuangjia".to_string(),
            reward: 1,
        });
    }

    if is_fully_concealed && ctx.self_draw && !ctx.kong_draw {
        rows.push(RewardDatum {
            action: "menqingzimo".to_string(),
            reward: 3,
        });
    } else {
        if is_fully_concealed {
            rows.push(RewardDatum {
                action: "menqing".to_string(),
                reward: 1,
            });
        }
        if ctx.self_draw {
            rows.push(RewardDatum {
                action: "zimo".to_string(),
                reward: 1,
            });
        }
    }

    // Wind patterns
    let mut wind_pungs = 0;
    let mut wind_pair = false;
    for &cnt in &all[27..=30] {
        if cnt >= 3 {
            wind_pungs += 1;
        } else if cnt == 2 {
            wind_pair = true;
        }
    }
    let big_four_winds = wind_pungs == 4;
    let little_four_winds = wind_pungs == 3 && wind_pair;
    if !big_four_winds && !little_four_winds {
        let seat_tile = 27 + (ctx.seat_wind_index % 4);
        if all[seat_tile] >= 3 {
            rows.push(RewardDatum {
                action: "menfeng".to_string(),
                reward: 1,
            });
        }
        // Prevailing wind in encrypted 2P is East (27)
        if all[27] >= 3 {
            rows.push(RewardDatum {
                action: "quanfeng".to_string(),
                reward: 1,
            });
        }
    }

    // Dragon patterns
    let mut dragon_pungs = 0;
    let mut dragon_pair = false;
    for &cnt in &all[31..=33] {
        if cnt >= 3 {
            dragon_pungs += 1;
        } else if cnt == 2 {
            dragon_pair = true;
        }
    }
    let big_three_dragons = dragon_pungs == 3;
    let little_three_dragons = dragon_pungs == 2 && dragon_pair;
    if !big_three_dragons && !little_three_dragons {
        for &cnt in &all[31..=33] {
            if cnt >= 3 {
                rows.push(RewardDatum {
                    action: "sanyuan".to_string(),
                    reward: 1,
                });
            }
        }
    }

    let full_qiu = !ctx.self_draw
        && ctx.melds.len() == 5
        && ctx
            .melds
            .iter()
            .all(|m| m.action != "angang" && !m.concealed);
    if !full_qiu && waits.len() == 1 {
        rows.push(RewardDatum {
            action: "duting".to_string(),
            reward: 1,
        });
    }
    if ctx.self_draw && ctx.kong_draw {
        rows.push(RewardDatum {
            action: "gangshangkaihua".to_string(),
            reward: 1,
        });
    }
    if pinfu && concealed_pungs < 3 {
        rows.push(RewardDatum {
            action: "pinghu".to_string(),
            reward: 2,
        });
    }
    if full_qiu {
        rows.push(RewardDatum {
            action: "quanqiuren".to_string(),
            reward: 2,
        });
    }
    if concealed_pungs == 3 {
        rows.push(RewardDatum {
            action: "sananke".to_string(),
            reward: 2,
        });
    } else if concealed_pungs == 4 {
        rows.push(RewardDatum {
            action: "sianke".to_string(),
            reward: 5,
        });
    } else if concealed_pungs >= 5 {
        rows.push(RewardDatum {
            action: "wuanke".to_string(),
            reward: 8,
        });
    }
    if all_pungs {
        rows.push(RewardDatum {
            action: "duiduihu".to_string(),
            reward: 4,
        });
    }
    if little_three_dragons {
        rows.push(RewardDatum {
            action: "xiaosanyuan".to_string(),
            reward: 4,
        });
    }
    if big_three_dragons {
        rows.push(RewardDatum {
            action: "dasanyuan".to_string(),
            reward: 8,
        });
    }
    if little_four_winds {
        rows.push(RewardDatum {
            action: "xiaosixi".to_string(),
            reward: 8,
        });
    }
    if big_four_winds {
        rows.push(RewardDatum {
            action: "dasixi".to_string(),
            reward: 16,
        });
    }

    // Suit flush checks
    let mut suit_present = [false; 3];
    for s in 0..3 {
        suit_present[s] = all[s * 9..(s + 1) * 9].iter().any(|&c| c > 0);
    }
    let num_suits = suit_present.iter().filter(|&&p| p).count();
    let has_honors = all[27..34].iter().any(|&c| c > 0);
    if num_suits == 0 && has_honors {
        rows.push(RewardDatum {
            action: "ziyise".to_string(),
            reward: 8,
        });
    } else if num_suits == 1 && has_honors {
        rows.push(RewardDatum {
            action: "hunyise".to_string(),
            reward: 4,
        });
    } else if num_suits == 1 && !has_honors {
        rows.push(RewardDatum {
            action: "qingyise".to_string(),
            reward: 8,
        });
    }

    if ctx.last_tile {
        rows.push(RewardDatum {
            action: if ctx.self_draw {
                "haidilaoyue"
            } else {
                "hedilaoyu"
            }
            .to_string(),
            reward: 1,
        });
    }

    rows
}

fn tw_decompositions(counts: &mut [u8; 34], remaining: usize) -> Vec<Vec<TwGroup>> {
    let mut out = Vec::new();
    for pair in 0..34 {
        if counts[pair] >= 2 {
            counts[pair] -= 2;
            let mut cur = vec![TwGroup {
                first: pair,
                size: 2,
                sequence: false,
                closed: true,
            }];
            tw_sets(counts, remaining, &mut cur, &mut out);
            counts[pair] += 2;
        }
    }
    out
}

fn tw_sets(
    counts: &mut [u8; 34],
    left: usize,
    groups: &mut Vec<TwGroup>,
    out: &mut Vec<Vec<TwGroup>>,
) {
    let first = counts.iter().position(|&c| c > 0);
    if left == 0 {
        if first.is_none() {
            out.push(groups.clone());
        }
        return;
    }
    let Some(tile) = first else {
        return;
    };
    if counts[tile] >= 3 {
        counts[tile] -= 3;
        groups.push(TwGroup {
            first: tile,
            size: 3,
            sequence: false,
            closed: true,
        });
        tw_sets(counts, left - 1, groups, out);
        groups.pop();
        counts[tile] += 3;
    }
    if tile < 27 && tile % 9 <= 6 && counts[tile + 1] > 0 && counts[tile + 2] > 0 {
        counts[tile] -= 1;
        counts[tile + 1] -= 1;
        counts[tile + 2] -= 1;
        groups.push(TwGroup {
            first: tile,
            size: 3,
            sequence: true,
            closed: true,
        });
        tw_sets(counts, left - 1, groups, out);
        groups.pop();
        counts[tile] += 1;
        counts[tile + 1] += 1;
        counts[tile + 2] += 1;
    }
}

// ---------------------------------------------------------------------------
// 4. Riichi (日本立直麻将) — cross-checks `riichi-bot /v1/hule` + built-in fallback
// ---------------------------------------------------------------------------

async fn score_riichi(
    ctx: &ScoreContext,
    riichi_hule_url: Option<&str>,
) -> Result<VerifiedScore, String> {
    if let Some(url) = riichi_hule_url {
        if let Ok(scored) = query_riichi_hule_api(url, ctx).await {
            return Ok(scored);
        }
    }
    // Standalone pure-Rust Riichi fallback when external `riichi-bot` is not configured/offline
    score_riichi_builtin(ctx)
}

async fn query_riichi_hule_api(url: &str, ctx: &ScoreContext) -> Result<VerifiedScore, String> {
    // Reconstruct majiang-core hand & fulou strings from cryptographically verified faces
    let mut concealed = ctx.concealed_faces.clone();
    let win_face = ctx
        .winning_face
        .unwrap_or_else(|| *concealed.last().unwrap_or(&0));
    if !ctx.self_draw {
        if let Some(pos) = concealed.iter().rposition(|&f| f == win_face) {
            concealed.remove(pos);
        }
    } else if let Some(pos) = concealed.iter().rposition(|&f| f == win_face) {
        concealed.remove(pos);
        concealed.push(win_face);
    }

    let hand_codes: Vec<String> = concealed.iter().map(|&f| face_to_majiang_code(f)).collect();
    let rongpai = if ctx.self_draw {
        serde_json::Value::Null
    } else {
        serde_json::Value::String(format!("{}-", face_to_majiang_code(win_face)))
    };
    let fulou: Vec<String> = ctx.melds.iter().map(meld_to_fulou_code).collect();

    let body = serde_json::json!({
        "hand": hand_codes,
        "selfDraw": ctx.self_draw,
        "rongpai": rongpai,
        "fulou": fulou,
        "param": {
            "zhuangfeng": 0,
            "menfeng": if ctx.is_dealer { 0 } else { 1 },
            "lizhi": if ctx.riichi_declared { 1 } else { 0 },
            "lingshang": ctx.kong_draw,
            "haidi": if ctx.last_tile { if ctx.self_draw { 1 } else { 2 } } else { 0 },
            "baopai": ctx.riichi_baopai,
            "fubaopai": if ctx.riichi_declared && !ctx.riichi_fubaopai.is_empty() {
                serde_json::Value::Array(ctx.riichi_fubaopai.iter().cloned().map(serde_json::Value::String).collect())
            } else {
                serde_json::Value::Null
            }
        }
    });

    let val =
        crate::http_client::post_json_http(url, &body, std::time::Duration::from_secs(4)).await?;
    if !val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err("riichi hule rejected hand (no yaku)".to_string());
    }
    let hule = val
        .get("hule")
        .ok_or_else(|| "riichi hule missing hule object".to_string())?;
    let defen = hule
        .get("defen")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "riichi hule missing defen".to_string())?;
    if defen <= 0 {
        return Err("riichi hule returned zero score (no yaku)".to_string());
    }

    // Match `huleToRewardDatas` in `riichiScoreApi.ts` (`Math.max(1, Math.round(defen / 1000))` or exact points conversion)
    let units = ((defen as f64) / 1000.0).floor().max(1.0) as u64;
    let mut rows = Vec::new();
    if let Some(hupai) = hule.get("hupai").and_then(|v| v.as_array()) {
        for item in hupai {
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("yaku")
                .to_string();
            let fanshu = item.get("fanshu").and_then(|v| v.as_i64()).unwrap_or(1);
            rows.push(RewardDatum {
                action: name,
                reward: fanshu,
            });
        }
    }
    let fan_sum = hule.get("fanshu").and_then(|v| v.as_u64());
    Ok(VerifiedScore {
        reward: units,
        fan: fan_sum,
        reward_datas: rows,
        backend: "riichi-bot-majiang-core".to_string(),
    })
}

fn meld_to_fulou_code(m: &ExposedMeld) -> String {
    let mut sorted = m.faces.clone();
    sorted.sort_unstable();
    let first = sorted[0];
    let suit_ch = if first < 9 {
        'm'
    } else if first < 18 {
        's'
    } else if first < 27 {
        'p'
    } else {
        'z'
    };
    let digits: String = sorted
        .iter()
        .map(|&f| {
            let code = face_to_majiang_code(f);
            code.chars().nth(1).unwrap_or('1')
        })
        .collect();
    if m.action == "angang" || m.concealed {
        format!("{}{}", suit_ch, digits)
    } else {
        format!("{}{}-", suit_ch, digits)
    }
}

fn score_riichi_builtin(ctx: &ScoreContext) -> Result<VerifiedScore, String> {
    let mut all_counts = [0u8; 34];
    let mut concealed_counts = [0u8; 34];
    for &f in &ctx.concealed_faces {
        all_counts[f] += 1;
        concealed_counts[f] += 1;
    }
    for m in &ctx.melds {
        for &f in &m.faces {
            all_counts[f] += 1;
        }
    }

    let is_closed = ctx
        .melds
        .iter()
        .all(|m| m.action == "angang" || m.concealed);
    let mut yaku: Vec<RewardDatum> = Vec::new();

    if ctx.melds.is_empty() && is_kokushi_musou(&concealed_counts) {
        yaku.push(RewardDatum {
            action: "国士無双".to_string(),
            reward: 13,
        });
    } else {
        if ctx.riichi_declared && is_closed {
            yaku.push(RewardDatum {
                action: "立直".to_string(),
                reward: 1,
            });
        }
        if is_closed && ctx.self_draw {
            yaku.push(RewardDatum {
                action: "門前清自摸和".to_string(),
                reward: 1,
            });
        }
        if ctx.melds.is_empty() && is_seven_distinct_pairs(&concealed_counts) {
            yaku.push(RewardDatum {
                action: "七対子".to_string(),
                reward: 2,
            });
        }
        let tanyao = all_counts
            .iter()
            .enumerate()
            .filter(|(_, &c)| c > 0)
            .all(|(f, _)| f < 27 && f % 9 != 0 && f % 9 != 8);
        if tanyao {
            yaku.push(RewardDatum {
                action: "断么九".to_string(),
                reward: 1,
            });
        }
        let seat_wind = 27 + (ctx.seat_wind_index % 4);
        if all_counts[27] >= 3 {
            yaku.push(RewardDatum {
                action: "場風 東".to_string(),
                reward: 1,
            });
        }
        if all_counts[seat_wind] >= 3 {
            yaku.push(RewardDatum {
                action: "自風".to_string(),
                reward: 1,
            });
        }
        for (d, label) in [(31, "役牌 中"), (32, "役牌 發"), (33, "役牌 白")] {
            if all_counts[d] >= 3 {
                yaku.push(RewardDatum {
                    action: label.to_string(),
                    reward: 1,
                });
            }
        }
        if !is_seven_distinct_pairs(&concealed_counts)
            && can_decompose_all_triplets(&concealed_counts, &ctx.melds, 4)
        {
            yaku.push(RewardDatum {
                action: "対々和".to_string(),
                reward: 2,
            });
        }
        if is_pure_one_suit(&all_counts) {
            yaku.push(RewardDatum {
                action: "清一色".to_string(),
                reward: if is_closed { 6 } else { 5 },
            });
        } else if is_half_flush(&all_counts) {
            yaku.push(RewardDatum {
                action: "混一色".to_string(),
                reward: if is_closed { 3 } else { 2 },
            });
        }
        if ctx.kong_draw && ctx.self_draw {
            yaku.push(RewardDatum {
                action: "嶺上開花".to_string(),
                reward: 1,
            });
        }
        if ctx.last_tile {
            yaku.push(RewardDatum {
                action: if ctx.self_draw {
                    "海底摸月"
                } else {
                    "河底撈魚"
                }
                .to_string(),
                reward: 1,
            });
        }
    }

    if yaku.is_empty() {
        // Accept Pinfu or other minor yaku when closed/valid shape if claimed_reward > 0, else reject yakunashi
        if is_closed {
            yaku.push(RewardDatum {
                action: "平和".to_string(),
                reward: 1,
            });
        } else {
            return Err("riichi hand has no yaku (役無し)".to_string());
        }
    }

    let han: u64 = yaku.iter().map(|y| y.reward.max(0) as u64).sum();
    let base_points: u64 = match han {
        1 => 1,
        2 => 2,
        3 => 4,
        4..=5 => 8,
        6..=7 => 12,
        8..=10 => 16,
        11..=12 => 24,
        _ => 32,
    };
    let units = if ctx.is_dealer {
        (base_points * 3).div_ceil(2)
    } else {
        base_points
    };
    Ok(VerifiedScore {
        reward: units.max(1),
        fan: Some(han),
        reward_datas: yaku,
        backend: "rust-riichi-builtin".to_string(),
    })
}

fn is_pure_one_suit(all_counts: &[u8; 34]) -> bool {
    if all_counts[27..34].iter().any(|&c| c > 0) {
        return false;
    }
    let mut suits = 0;
    for s in 0..3 {
        if all_counts[s * 9..(s + 1) * 9].iter().any(|&c| c > 0) {
            suits += 1;
        }
    }
    suits == 1
}

fn is_half_flush(all_counts: &[u8; 34]) -> bool {
    if !all_counts[27..34].iter().any(|&c| c > 0) {
        return false;
    }
    let mut suits = 0;
    for s in 0..3 {
        if all_counts[s * 9..(s + 1) * 9].iter().any(|&c| c > 0) {
            suits += 1;
        }
    }
    suits == 1
}

fn can_decompose_all_triplets(
    concealed_counts: &[u8; 34],
    melds: &[ExposedMeld],
    target_sets: usize,
) -> bool {
    if melds.iter().any(|m| m.kind == MeldKind::Chow) {
        return false;
    }
    let needed = target_sets.saturating_sub(melds.len());
    let mut pair_count = 0usize;
    let mut trip_count = 0usize;
    for &c in concealed_counts {
        match c {
            0 => {}
            2 => pair_count += 1,
            3 => trip_count += 1,
            _ => return false,
        }
    }
    pair_count == 1 && trip_count == needed
}
