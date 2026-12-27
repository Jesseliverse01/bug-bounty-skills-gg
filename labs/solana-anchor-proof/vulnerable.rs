// Reading fixture only. Not compiled, not a deployable Anchor program.
// Each account below is missing the check named in the comment.
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct WithdrawVulnerable<'info> {
    // No Signer constraint: authority is just a key read from data.
    pub authority: AccountInfo<'info>,
    // UncheckedAccount: no owner check, no discriminator check.
    /// CHECK: nothing is checked, which is the bug being shown.
    pub config: UncheckedAccount<'info>,
    // Seeds checked, bump supplied by the caller.
    #[account(seeds = [b"vault", authority.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
    // Caller-supplied program id used for CPI.
    /// CHECK: program id is not pinned to the token program.
    pub token_program: AccountInfo<'info>,
}

#[account]
pub struct Vault {
    pub balance: u64,
    pub bump: u8,
}
