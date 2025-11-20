// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract SecureLockerAudit {

    struct FileRecord {
        string fileId;
        bytes32 merkleRoot;
        bytes32 fileHashPart1;
        bytes32 fileHashPart2;
        address owner;
        uint256 uploadTime;
    }

    struct AccessLog {
        address user;
        string fileId;
        string action;
        uint256 timestamp;
        bool merkleVerified;
    }

    mapping(string => FileRecord) public files;
    AccessLog[] public accessLogs;

    event FileUploaded(string fileId, address indexed owner, bytes32 merkleRoot);
    event FileAccessed(string fileId, address indexed user, string action, bool verified);

    function uploadFile(
        string memory _fileId,
        bytes32 _merkleRoot,
        bytes32 _fileHashPart1,
        bytes32 _fileHashPart2
    ) public {
        require(files[_fileId].uploadTime == 0, "File already exists");
        files[_fileId] = FileRecord({
            fileId: _fileId,
            merkleRoot: _merkleRoot,
            fileHashPart1: _fileHashPart1,
            fileHashPart2: _fileHashPart2,
            owner: msg.sender,
            uploadTime: block.timestamp
        });
        emit FileUploaded(_fileId, msg.sender, _merkleRoot);
    }

    function logAccess(
        string memory _fileId,
        string memory _action,
        bool _merkleVerified
    ) public {
        accessLogs.push(AccessLog({
            user: msg.sender,
            fileId: _fileId,
            action: _action,
            timestamp: block.timestamp,
            merkleVerified: _merkleVerified
        }));
        emit FileAccessed(_fileId, msg.sender, _action, _merkleVerified);
    }

    function getFileMerkleRoot(string memory _fileId) public view returns (bytes32) {
        return files[_fileId].merkleRoot;
    }

    function getAccessLogCount() public view returns (uint256) {
        return accessLogs.length;
    }
}
