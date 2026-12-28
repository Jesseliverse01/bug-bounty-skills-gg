module lab::vault {
    public struct Vault has key { id: UID, balance: u64 }
    public fun withdraw(vault: &mut Vault, amount: u64) {
        vault.balance = vault.balance - amount;
    }
}

// Added fixture: copyable capability and droppable receipt.
module lab::flash {
    public struct CopyCap has copy, drop { }
    public struct Receipt has drop { amount: u64 }
    public fun borrow(amount: u64): Receipt { Receipt { amount } }
    // Borrower can drop the Receipt and never repay.
}
