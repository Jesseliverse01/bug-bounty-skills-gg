// Reading fixture only. Not compiled, not a deployable Anchor program.
// The same context with the checks the vulnerable version skips.
use anchor_lang::prelude::*;
use anchor_spl::token_interface::TokenInterface;

#[derive(Accounts)]
pub struct WithdrawSafe<'info> {
    pub authority: Signer<'info>,
    // Account<T> enforces owner == program id and the discriminator.
    pub config: Account<'info, Config>,
    // Canonical bump stored at init and enforced here.
    #[account(
        seeds = [b"vault", authority.key().as_ref()],
        bump = vault.bump,
        has_one = authority
    )]
    pub vault: Account<'info, Vault>,
    // Program type pins the CPI target to a real token program.
    pub token_program: Interface<'info, TokenInterface>,
}

#[account]
pub struct Config {
    pub admin: Pubkey,
}

#[account]
pub struct Vault {
    pub authority: Pubkey,
    pub balance: u64,
    pub bump: u8,
}
