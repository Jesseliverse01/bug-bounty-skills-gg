//! The same vault, with the withdrawal bound to the stored admin.
//!
//! `withdraw` reads the admin address out of storage and calls
//! `require_auth` on it before moving anything. The recipient is
//! still a caller-supplied argument, and that is fine. What matters
//! is that the host will only let the call through when the admin
//! authorized this exact invocation, arguments included.
//!
//! Binding the check to the stored admin is the part people get
//! wrong. Calling `require_auth` on an address the caller passed in
//! proves the caller signed, which a stranger happily does while
//! draining the vault.

#![no_std]

use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
    Balance,
    Payout(Address),
}

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn __constructor(env: Env, admin: Address, balance: u64) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Balance, &balance);
    }

    pub fn admin(env: Env) -> Address {
        env.storage().instance().get(&DataKey::Admin).unwrap()
    }

    pub fn balance(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::Balance)
            .unwrap_or_default()
    }

    pub fn payout(env: Env, who: Address) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::Payout(who))
            .unwrap_or_default()
    }

    /// Move `amount` out of the vault to `to`.
    ///
    /// Only the admin recorded at construction can authorize this.
    /// A stranger signing their own transaction does not help them,
    /// because the authorization being checked is not theirs.
    pub fn withdraw(env: Env, to: Address, amount: u64) -> u64 {
        Self::admin(env.clone()).require_auth();

        let balance = Self::balance(env.clone());
        assert!(amount > 0, "amount must be positive");
        assert!(amount <= balance, "amount exceeds balance");

        env.storage()
            .instance()
            .set(&DataKey::Balance, &(balance - amount));
        let paid = Self::payout(env.clone(), to.clone());
        env.storage()
            .instance()
            .set(&DataKey::Payout(to), &(paid + amount));
        amount
    }
}

mod test;
