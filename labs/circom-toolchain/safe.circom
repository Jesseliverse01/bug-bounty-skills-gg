pragma circom 2.0.0;

// Same interface as vulnerable.circom, with the missing constraint added.
//
// The check that matters is amount <= balance. It is enforced by range
// checking balance, amount, and balance - amount to 32 bits each: if
// amount > balance, the subtraction wraps around the field prime and the
// result is far too large to fit in 32 bits, so no witness exists.
// The bit decomposition is written out by hand to keep this lab free of
// a circomlib dependency. `valid` is also forced to be a boolean.
template Withdraw() {
    signal input balance;
    signal input amount;
    signal input valid;
    signal output accepted;

    signal diff;
    diff <== balance - amount;

    signal balanceBits[32];
    signal amountBits[32];
    signal diffBits[32];
    var balanceSum = 0;
    var amountSum = 0;
    var diffSum = 0;
    for (var i = 0; i < 32; i++) {
        balanceBits[i] <-- (balance >> i) & 1;
        balanceBits[i] * (balanceBits[i] - 1) === 0;
        balanceSum += balanceBits[i] * (2 ** i);

        amountBits[i] <-- (amount >> i) & 1;
        amountBits[i] * (amountBits[i] - 1) === 0;
        amountSum += amountBits[i] * (2 ** i);

        diffBits[i] <-- (diff >> i) & 1;
        diffBits[i] * (diffBits[i] - 1) === 0;
        diffSum += diffBits[i] * (2 ** i);
    }
    balanceSum === balance;
    amountSum === amount;
    diffSum === diff;

    valid * (valid - 1) === 0;
    accepted <== valid;
}

component main {public [balance, amount]} = Withdraw();
