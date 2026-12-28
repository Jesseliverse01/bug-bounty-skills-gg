module lab::vault {
    public struct AdminCap has key { id: UID }
    public struct Vault has key { id: UID, balance: u64 }
    public fun withdraw(_cap: &AdminCap, vault: &mut Vault, amount: u64) {
        vault.balance = vault.balance - amount;
    }
}

// Added fixture: cap moves but never duplicates, receipt is a hot
// potato with no abilities, so repay must consume it.
module lab::flash {
    public struct Receipt { amount: u64 }
    public fun borrow(amount: u64): Receipt { Receipt { amount } }
    public fun repay(receipt: Receipt) {
        let Receipt { amount: _ } = receipt;
    }
}
