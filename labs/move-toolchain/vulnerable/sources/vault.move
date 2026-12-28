/// A vault whose withdrawal checks the amount and nothing else.
///
/// Anyone who knows the vault address can call `withdraw`. The caller
/// never has to prove they own the vault or hold any capability, so a
/// stranger can take the whole balance. The unit test in this file
/// runs that exact call with the real Move compiler and VM.
module vault_lab::vault {
    const E_INSUFFICIENT_BALANCE: u64 = 1;

    struct Vault has key {
        balance: u64,
    }

    public entry fun init(admin: &signer, amount: u64) {
        move_to(admin, Vault { balance: amount });
    }

    /// The bug. There is no capability, witness, or sender check here.
    /// The caller is accepted and ignored, and the withdrawn amount
    /// is handed straight back to whoever called.
    public fun withdraw(
        _caller: &signer,
        vault_addr: address,
        amount: u64,
    ): u64 acquires Vault {
        let vault = borrow_global_mut<Vault>(vault_addr);
        assert!(vault.balance >= amount, E_INSUFFICIENT_BALANCE);
        vault.balance = vault.balance - amount;
        amount
    }

    /// Transaction-callable form of the same unchecked withdrawal.
    public entry fun withdraw_entry(
        caller: &signer,
        vault_addr: address,
        amount: u64,
    ) acquires Vault {
        let _taken = withdraw(caller, vault_addr, amount);
    }

    #[view]
    public fun vault_balance(vault_addr: address): u64 acquires Vault {
        borrow_global<Vault>(vault_addr).balance
    }

    #[test(admin = @0xCAFE, stranger = @0xBEEF)]
    fun stranger_drains_the_vault(
        admin: &signer,
        stranger: &signer,
    ) acquires Vault {
        init(admin, 100);
        assert!(vault_balance(@0xCAFE) == 100, 100);

        // The stranger holds nothing and proves nothing. It still works.
        let taken = withdraw(stranger, @0xCAFE, 100);

        assert!(taken == 100, 101);
        assert!(vault_balance(@0xCAFE) == 0, 102);
    }
}
