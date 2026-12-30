//! Supplementary H5a replay. Compile beside an unmodified, pinned efuse.rs.
#![forbid(unsafe_code)]
#[allow(dead_code)]
mod efuse;
use efuse::{convex_mixture_log_e_from_log_p, EntityState, Plane, Tactic};

fn main() {
    for mask in 0..256_u32 {
        let mut state = EntityState::new(1, 1);
        let logs = Plane::ALL.map(|plane| {
            let x = f64::from((mask >> (7 - plane.idx()) & 1) * 2);
            state.merge_plane_evidence(plane, x, 1, 0, Tactic::Recon);
            // ln(+0) = -∞. The live log-input helper applies its own lower clamp.
            x.ln()
        });
        let helper = convex_mixture_log_e_from_log_p(&logs).exp();
        let snapshot = state.compute_fusion(1).0.exp();
        println!("{mask} {helper:.17e} {snapshot:.17e}");
    }
}
