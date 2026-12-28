template Withdraw() {
    signal input balance;
    signal input amount;
    signal input valid;
    signal output accepted;
    accepted <== valid;
}
