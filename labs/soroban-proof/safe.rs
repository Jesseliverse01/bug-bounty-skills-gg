// Reading fixture only. Not compiled with the Soroban SDK.
// Same surface with auth bound to the call, the token id pinned at
// init, and TTL extended on write and on access.
#![no_std]
use soroban_sdk::{contract, contractimpl, symbol_short, token, Address, Env, Symbol};

const TOKEN: Symbol = symbol_short!("TOKEN");
const TTL_THRESHOLD: u32 = 1_000;
const TTL_EXTEND_TO: u32 = 10_000;

#[contract]
pub struct Wrapper;

#[contractimpl]
impl Wrapper {
    pub fn init(env: Env, token_id: Address) {
        env.storage().instance().set(&TOKEN, &token_id);
    }

    pub fn transfer_from(env: Env, spender: Address, from: Address,
                         to: Address, amount: i128) {
        // Auth binds this spender to this exact invocation and args.
        spender.require_auth();
        let token_id: Address = env.storage().instance().get(&TOKEN).unwrap();
        let client = token::Client::new(&env, &token_id);
        client.transfer_from(&env.current_contract_address(), &from, &to, &amount);
    }

    pub fn put_position(env: Env, user: Address, amount: i128) {
        user.require_auth();
        env.storage().persistent().set(&user, &amount);
        env.storage().persistent()
            .extend_ttl(&user, TTL_THRESHOLD, TTL_EXTEND_TO);
    }
}
