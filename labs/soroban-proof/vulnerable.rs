// Reading fixture only. Not compiled with the Soroban SDK.
// The bugs: auth checked for the wrong thing, allowance spent with no
// spender auth, token id taken from the caller, TTL never extended.
#![no_std]
use soroban_sdk::{contract, contractimpl, token, Address, Env};

#[contract]
pub struct Wrapper;

#[contractimpl]
impl Wrapper {
    pub fn transfer_from(env: Env, token_id: Address, from: Address,
                         to: Address, amount: i128) {
        // No spender.require_auth() anywhere. Anyone who finds an
        // existing allowance to this contract can spend it.
        let client = token::Client::new(&env, &token_id);
        client.transfer_from(&env.current_contract_address(), &from, &to, &amount);
    }

    pub fn put_position(env: Env, user: Address, amount: i128) {
        env.storage().persistent().set(&user, &amount);
        // No extend_ttl: the entry archives on the default schedule
        // and later reads fail until someone pays to restore it.
    }
}
