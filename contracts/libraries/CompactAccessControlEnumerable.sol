// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

/**
 * @title  CompactAccessControlEnumerable
 * @author Pharmacy Fiduciary Commons
 * @notice Gas- and bytecode-compact drop-in implementation of OpenZeppelin's
 *         IAccessControlEnumerable + IERC165 interface using custom errors instead of
 *         Strings.toHexString formatting so PBMRebateTreasury stays within EIP-170.
 */
abstract contract CompactAccessControlEnumerable {
    error AccessControlUnauthorizedAccount(address account, bytes32 neededRole);
    error AccessControlBadConfirmation();

    event RoleAdminChanged(bytes32 indexed role, bytes32 indexed previousAdminRole, bytes32 indexed newAdminRole);
    event RoleGranted(bytes32 indexed role, address indexed account, address indexed sender);
    event RoleRevoked(bytes32 indexed role, address indexed account, address indexed sender);

    struct RoleData {
        bytes32 adminRole;
        address[] members;
        mapping(address => uint256) indexPlusOne;
    }

    bytes32 public constant DEFAULT_ADMIN_ROLE = 0x00;
    mapping(bytes32 => RoleData) private _roles;

    function supportsInterface(bytes4 interfaceId) public view virtual returns (bool) {
        return
            interfaceId == 0x01ffc9a7 || // IERC165
            interfaceId == 0x7965db0b || // IAccessControl
            interfaceId == 0x5a05180f;   // IAccessControlEnumerable
    }

    function hasRole(bytes32 role, address account) public view virtual returns (bool) {
        return _roles[role].indexPlusOne[account] != 0;
    }

    function getRoleAdmin(bytes32 role) public view virtual returns (bytes32) {
        return _roles[role].adminRole;
    }

    function getRoleMember(bytes32 role, uint256 index) public view virtual returns (address) {
        return _roles[role].members[index];
    }

    function getRoleMemberCount(bytes32 role) public view virtual returns (uint256) {
        return _roles[role].members.length;
    }

    function grantRole(bytes32 role, address account) public virtual {
        _checkRole(getRoleAdmin(role));
        _grantRole(role, account);
    }

    function revokeRole(bytes32 role, address account) public virtual {
        _checkRole(getRoleAdmin(role));
        _revokeRole(role, account);
    }

    function renounceRole(bytes32 role, address account) public virtual {
        if (account != msg.sender) revert AccessControlBadConfirmation();
        _revokeRole(role, account);
    }

    function _checkRole(bytes32 role) internal view virtual {
        if (!hasRole(role, msg.sender)) {
            revert AccessControlUnauthorizedAccount(msg.sender, role);
        }
    }

    function _setRoleAdmin(bytes32 role, bytes32 adminRole) internal virtual {
        bytes32 previousAdminRole = getRoleAdmin(role);
        _roles[role].adminRole = adminRole;
        emit RoleAdminChanged(role, previousAdminRole, adminRole);
    }

    function _grantRole(bytes32 role, address account) internal virtual {
        RoleData storage rd = _roles[role];
        if (rd.indexPlusOne[account] == 0) {
            rd.members.push(account);
            rd.indexPlusOne[account] = rd.members.length;
            emit RoleGranted(role, account, msg.sender);
        }
    }

    function _revokeRole(bytes32 role, address account) internal virtual {
        RoleData storage rd = _roles[role];
        uint256 idxPlusOne = rd.indexPlusOne[account];
        if (idxPlusOne != 0) {
            uint256 idx = idxPlusOne - 1;
            uint256 lastIdx = rd.members.length - 1;
            if (idx != lastIdx) {
                address lastMember = rd.members[lastIdx];
                rd.members[idx] = lastMember;
                rd.indexPlusOne[lastMember] = idx + 1;
            }
            rd.members.pop();
            delete rd.indexPlusOne[account];
            emit RoleRevoked(role, account, msg.sender);
        }
    }
}
