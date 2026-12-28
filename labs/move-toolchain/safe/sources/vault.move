/// The same vault, with withdrawal gated by an admin capability.
///
/// `init` creates one `AdminCap` and stores it under the admin. The
/// struct has no `copy` or `drop`, and only this module can create
/// it, so a stranger cannot forge one. The value-moving function
/// takes the capability as a required argument, and the caller check
/// refuses anyone whose own account does not hold it.
module vault_lab::vault {
    const E_INSUFFICIENT_BALANCE: u64 = 1;
    const E_NOT_ADMIN: u64 = 2;

    struct Vault has key {
        balance: u64,
    }

    /// The capability. No `copy`, no `drop`, no `store`, so it cannot
    /// be duplicated or moved around outside this module's rules.
    struct AdminCap has key {}

    public entry fun init(admin: &signer, amount: u64) {
        move_to(admin, Vault { balance: amount });
        move_to(admin, AdminCap {});
    }

    /// The value-moving code requires the capability itself. There is
    /// no way to call this without presenting an `AdminCap`, and no
    /// way for a stranger to obtain one.
    public fun withdraw(
        _cap: &AdminCap,
        vault_addr: address,
        amount: u64,
    ): u64 acquires Vault {
        let vault = borrow_global_mut<Vault>(vault_addr);
        assert!(vault.balance >= amount, E_INSUFFICIENT_BALANCE);
        vault.balance = vault.balance - amount;
        amount
    }

    /// Caller check used by the entry wrapper in a production Aptos
    /// package, where `caller_addr` comes from
    /// `signer::address_of(caller)` and never from a transaction
    /// argument. It stays private here so nobody can call it with an
    /// address they do not control. This lab carries no framework
    /// dependency, so the wrapper itself is left to the README.
    fun withdraw_for_caller(
        caller_addr: address,
        vault_addr: address,
        amount: u64,
    ): u64 acquires Vault, AdminCap {
        assert!(exists<AdminCap>(caller_addr), E_NOT_ADMIN);
        let cap = borrow_global<AdminCap>(caller_addr);
        withdraw(cap, vault_addr, amount)
    }

    #[view]
    public fun vault_balance(vault_addr: address): u64 acquires Vault {
        borrow_global<Vault>(vault_addr).balance
    }

    #[test(admin = @0xCAFE, stranger = @0xBEEF)]
    #[expected_failure(abort_code = 2, location = Self)]
    fun stranger_is_rejected(
        admin: &signer,
        stranger: &signer,
    ) acquires Vault, AdminCap {
        init(admin, 100);
        let _ = stranger;
        // Same withdrawal that drains the vulnerable vault. It aborts
        // with E_NOT_ADMIN because the stranger holds no AdminCap.
        let _taken = withdraw_for_caller(@0xBEEF, @0xCAFE, 100);
    }

    #[test(admin = @0xCAFE)]
    fun admin_can_still_withdraw(admin: &signer) acquires Vault, AdminCap {
        init(admin, 100);
        let taken = withdraw_for_caller(@0xCAFE, @0xCAFE, 40);
        assert!(taken == 40, 100);
        assert!(vault_balance(@0xCAFE) == 60, 101);
    }
}
