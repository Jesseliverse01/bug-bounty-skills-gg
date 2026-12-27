//! A vault that anyone can withdraw from.
//!
//! The balance is a plain number in instance storage and each
//! withdrawal credits a payout entry for the recipient, so a test can
//! show exactly who ended up with the money. Swapping in a real token
//! transfer would not change the question this lab asks.
//!
//! The bug is what is missing. `withdraw` checks the amount and
//! nothing else. It never asks who authorized the call, so any
//! address can name itself as the recipient and take the balance.
//! The safe contract next door is this same code with one line added.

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
    /// There is no `require_auth` here, on the admin or on anyone
    /// else. That is the whole finding.
    pub fn withdraw(env: Env, to: Address, amount: u64) -> u64 {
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
