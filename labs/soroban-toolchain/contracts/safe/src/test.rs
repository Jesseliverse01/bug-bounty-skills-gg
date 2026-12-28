#![cfg(test)]

use soroban_sdk::{
    testutils::{Address as _, MockAuth, MockAuthInvoke},
    Address, Env, IntoVal,
};

use crate::{Vault, VaultClient};

#[test]
fn stranger_is_rejected_even_signing_for_themselves() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let stranger = Address::generate(&env);

    let contract_id = env.register(Vault, (&admin, 100_u64));
    let client = VaultClient::new(&env, &contract_id);

    // The stranger does everything a real attacker can do. They sign
    // their own transaction and authorize the exact withdrawal they
    // want, paying themselves the full balance. It still fails,
    // because the contract checks the stored admin's authorization,
    // not the caller's.
    env.mock_auths(&[MockAuth {
        address: &stranger,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "withdraw",
            args: (&stranger, 100_u64).into_val(&env),
            sub_invokes: &[],
        },
    }]);

    let result = client.try_withdraw(&stranger, &100);

    assert!(result.is_err());
    assert_eq!(client.balance(), 100);
    assert_eq!(client.payout(&stranger), 0);
}

#[test]
fn admin_can_still_withdraw() {
    let env = Env::default();
    let admin = Address::generate(&env);

    let contract_id = env.register(Vault, (&admin, 100_u64));
    let client = VaultClient::new(&env, &contract_id);

    env.mock_auths(&[MockAuth {
        address: &admin,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "withdraw",
            args: (&admin, 40_u64).into_val(&env),
            sub_invokes: &[],
        },
    }]);

    let taken = client.withdraw(&admin, &40);
    // Read this before any other client call. `env.auths()` reports
    // the most recent invocation, so a later `balance()` call would
    // replace the withdrawal's record with its own empty one.
    let auths = env.auths();

    assert_eq!(taken, 40);
    assert_eq!(client.balance(), 60);
    assert_eq!(client.payout(&admin), 40);
    // The authorization the host recorded is the admin's, for this
    // contract's `withdraw`. That is the check doing its job, not a
    // withdrawal that happens to be broken for everyone.
    assert_eq!(auths.len(), 1);
    assert_eq!(auths[0].0, admin);
}
