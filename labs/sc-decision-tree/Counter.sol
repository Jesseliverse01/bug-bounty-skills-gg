// Lab fixture: no decision-tree surface. The scan must say
// not-detected for all seven, never proven absent.
contract Counter {
    uint256 public count;

    function bump() external {
        count += 1;
    }
}
