use anchor_lang::prelude::*;

// Lab-only program id. It is the base58 encoding of
// sha256("anchor-toolchain/vault-vulnerable/v1"), so no deploy
// keypair exists for it and none is committed to the repo. LiteSVM
// loads the compiled program at this id in the tests. Deploying
// anywhere real would need a fresh keypair and `anchor keys sync`.
declare_id!("9k43ky962DH87M6ev44YVXcn25dAfgFXhTg2dVspCzZS");

pub const VAULT_SEED: &[u8] = b"vault";
/// Lamports moved into the vault at initialize time, on top of the
/// rent-exempt minimum Anchor pays when it creates the account.
pub const VAULT_FUNDING_LAMPORTS: u64 = 2_000_000_000;

#[program]
pub mod vault_vulnerable {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        ctx.accounts.vault.authority = ctx.accounts.authority.key();
        ctx.accounts.vault.bump = ctx.bumps.vault;

        let cpi_accounts = anchor_lang::system_program::Transfer {
            from: ctx.accounts.authority.to_account_info(),
            to: ctx.accounts.vault.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(anchor_lang::system_program::ID, cpi_accounts);
        anchor_lang::system_program::transfer(cpi_ctx, VAULT_FUNDING_LAMPORTS)?;

        msg!("vault initialized for {}", ctx.accounts.vault.authority);
        Ok(())
    }

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        require!(amount > 0, ErrorCode::InvalidAmount);
        let vault_info = ctx.accounts.vault.to_account_info();
        require!(
            amount <= vault_info.lamports(),
            ErrorCode::InsufficientFunds
        );

        // The bug is everything that is missing here. Nothing checks
        // that the caller signed, and nothing compares the caller
        // with the authority stored in the vault at initialize time.
        // Whoever sends this instruction names the recipient, so a
        // stranger can point it at their own wallet and drain the
        // vault. The LiteSVM test does exactly that.
        let recipient_info = ctx.accounts.recipient.to_account_info();
        **vault_info.try_borrow_mut_lamports()? -= amount;
        **recipient_info.try_borrow_mut_lamports()? += amount;

        msg!("withdrew {} lamports", amount);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(
        init,
        payer = authority,
        space = 8 + Vault::INIT_SPACE,
        seeds = [VAULT_SEED],
        bump
    )]
    pub vault: Account<'info, Vault>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, seeds = [VAULT_SEED], bump = vault.bump)]
    pub vault: Account<'info, Vault>,
    /// CHECK: this is the whole point of the lab. The caller is an
    /// unchecked account, not a Signer, and there is no has_one
    /// constraint tying it to vault.authority. Anchor only checks
    /// that the account exists. Anyone can pass any pubkey here,
    /// including their own, without the authority's signature.
    pub caller: UncheckedAccount<'info>,
    #[account(mut)]
    pub recipient: SystemAccount<'info>,
}

#[account]
#[derive(InitSpace)]
pub struct Vault {
    pub authority: Pubkey,
    pub bump: u8,
}

#[error_code]
pub enum ErrorCode {
    #[msg("withdraw amount must be greater than zero")]
    InvalidAmount,
    #[msg("vault does not hold that many lamports")]
    InsufficientFunds,
}
