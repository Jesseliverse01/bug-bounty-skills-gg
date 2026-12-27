// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Original gg snippet: voting power from a past snapshot block, so
// tokens borrowed today carry no weight.
interface IGov {
    function vote(uint256 proposalId, uint256 weight) external;
}

interface ICheckpointToken {
    function getPastVotes(address account, uint256 blockNumber)
        external view returns (uint256);
}

contract FlashGovSafe {
    IGov public gov;
    ICheckpointToken public token;
    mapping(uint256 => uint256) public snapshotBlock;

    function vote(uint256 proposalId) external {
        uint256 weight =
            token.getPastVotes(msg.sender, snapshotBlock[proposalId]);
        require(weight > 0, "no snapshot weight");
        gov.vote(proposalId, weight);
    }
}
