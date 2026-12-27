pragma circom 2.0.0;

// Under-constrained withdrawal check.
//
// `balance` and `amount` are public, so the verifier sees the statement
// "accepted, balance, amount". Nothing in the constraints ties `accepted`
// to either of them. The prover just supplies the private hint valid = 1
// and the circuit happily outputs accepted = 1, even when amount > balance.
// This is the classic missing-constraint shape: the signal that decides
// validity is asserted by the prover instead of derived in-circuit.
template Withdraw() {
    signal input balance;
    signal input amount;
    signal input valid;
    signal output accepted;

    accepted <== valid;
}

component main {public [balance, amount]} = Withdraw();
