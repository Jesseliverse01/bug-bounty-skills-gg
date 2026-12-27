template Withdraw() {
    signal input balance;
    signal input amount;
    signal input valid;
    signal output accepted;
    signal diff;
    diff <== balance - amount;
    valid * (valid - 1) === 0;
    valid === 1;
    accepted <== valid;
}
