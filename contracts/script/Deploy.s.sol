// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ShardBeeEscrow} from "../src/ShardBeeEscrow.sol";

interface VmBroadcast {
    function startBroadcast() external;
    function stopBroadcast() external;
}

/// @notice Deterministic CREATE2 deployment script via Arachnid's Deterministic Deployment Proxy.
contract Deploy {
    VmBroadcast private constant vm = VmBroadcast(address(uint160(uint256(keccak256("hevm cheat code")))));

    address public constant CREATE2_PROXY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes32 public constant CREATE2_SALT = keccak256("ShardBeeEscrow:v1");

    error ProxyNotDeployed();
    error Create2DeployFailed();

    function predictedAddress() public pure returns (address) {
        bytes32 initCodeHash = keccak256(type(ShardBeeEscrow).creationCode);
        return address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), CREATE2_PROXY, CREATE2_SALT, initCodeHash))))
        );
    }

    function deploy() public returns (ShardBeeEscrow escrow) {
        if (CREATE2_PROXY.code.length == 0) revert ProxyNotDeployed();
        address expected = predictedAddress();
        if (expected.code.length == 0) {
            (bool ok,) = CREATE2_PROXY.call(abi.encodePacked(CREATE2_SALT, type(ShardBeeEscrow).creationCode));
            if (!ok || expected.code.length == 0) revert Create2DeployFailed();
        }
        escrow = ShardBeeEscrow(expected);
    }

    function run() external returns (ShardBeeEscrow escrow) {
        vm.startBroadcast();
        escrow = deploy();
        vm.stopBroadcast();
    }
}
