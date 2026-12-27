#![cfg(test)]

use soroban_sdk::{testutils::Address as _, Address, Env};

use crate::{Vault, VaultClient};

#[test]
fn stranger_drains_the_vault() {
    let env = Env::default();
    // No auth is mocked anywhere in this test. If `withdraw` asked
    // anyone to authorize the call, it would fail here.
    let admin = Address::generate(&env);
    let stranger = Address::generate(&env);

    let contract_id = env.register(Vault, (&admin, 100_u64));
    let client = VaultClient::new(&env, &contract_id);
    assert_eq!(client.balance(), 100);

    let taken = client.withdraw(&stranger, &100);
    // Read this before any other client call. `env.auths()` reports
    // the most recent invocation.
    let auths = env.auths();

    assert_eq!(taken, 100);
    assert_eq!(client.balance(), 0);
    assert_eq!(client.payout(&stranger), 100);
    assert_eq!(client.payout(&admin), 0);
    // The host recorded no authorization for the withdrawal, because
    // the contract never asked for one.
    assert!(auths.is_empty());
}
