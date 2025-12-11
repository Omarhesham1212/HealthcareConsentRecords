// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract OwnablePausable {
    address public owner;
    bool public paused;
    error NotOwner();
    error ZeroAddress();
    error Paused();
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event PausedStateChanged(bool paused);
    constructor() { owner = msg.sender; emit OwnershipTransferred(address(0), msg.sender); }
    modifier onlyOwner() { if (msg.sender != owner) revert NotOwner(); _; }
    modifier whenNotPaused() { if (paused) revert Paused(); _; }
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }
    function setPaused(bool value) external onlyOwner { paused = value; emit PausedStateChanged(value); }
}

contract HealthcareConsentRecords is OwnablePausable {
    struct Consent { bool canAccess; bool canSubmit; uint64 expiresAt; bytes32 scope; }
    struct ProviderProfile { bool registered; bool verified; string name; string uri; }
    struct Record {
        uint256 id;
        address patient;
        address provider;
        bytes32 dataHash;
        bytes32 metaHash;
        uint64 timestamp;
        bool patientOnly;
        string recordType;
    }
    error BadNonce();
    error BadIndex();
    error BadId();
    error NotPatientOrDelegate();
    error NotAuthorized();
    error ConsentInactive();
    error ProviderNotVerified();
    mapping(address => mapping(address => Consent)) public consents;
    mapping(address => mapping(address => uint256)) public nonces;
    mapping(address => mapping(address => bool)) public delegates;
    mapping(address => bool) public requireVerifiedProviders;
    mapping(address => bool) public defaultPatientOnly;
    mapping(address => ProviderProfile) public providerProfiles;
    mapping(uint256 => Record) public records;
    uint256 public recordCount;
    mapping(address => uint256[]) private patientRecordIds;
    mapping(address => mapping(address => uint256[])) private patientProviderRecordIds;
    event DelegateUpdated(address indexed patient, address indexed delegate, bool enabled);
    event RequireVerifiedProvidersSet(address indexed patient, bool enabled);
    event DefaultRecordVisibilitySet(address indexed patient, bool patientOnly);
    event ProviderRegistered(address indexed provider, string name, string uri);
    event ProviderVerified(address indexed provider, bool verified);
    event ConsentSet(address indexed patient, address indexed provider, bool canAccess, bool canSubmit, uint64 expiresAt, bytes32 scope);
    event ConsentRevoked(address indexed patient, address indexed provider);
    event RecordSubmitted(uint256 indexed id, address indexed patient, address indexed provider, bytes32 dataHash, bytes32 metaHash, string recordType, uint256 timestamp);
    event RecordVisibilityUpdated(uint256 indexed id, bool patientOnly);
    modifier onlyPatientOrDelegate(address patient) {
        if (msg.sender != patient && !delegates[patient][msg.sender]) revert NotPatientOrDelegate();
        _;
    }
    function hashRecord(string calldata recordPlaintext) public pure returns (bytes32) { return keccak256(abi.encodePacked(recordPlaintext)); }
    function hashMeta(string calldata metaPlaintext) public pure returns (bytes32) { return keccak256(abi.encodePacked(metaPlaintext)); }
    function recordTypeHash(string calldata recordType) public pure returns (bytes32) { return keccak256(bytes(recordType)); }
    function _recordTypeHashMem(string memory recordType) internal pure returns (bytes32) { return keccak256(bytes(recordType)); }
    function registerProvider(string calldata name, string calldata uri) external {
        ProviderProfile storage p = providerProfiles[msg.sender];
        p.registered = true;
        p.name = name;
        p.uri = uri;
        emit ProviderRegistered(msg.sender, name, uri);
    }
    function updateProviderProfile(string calldata name, string calldata uri) external {
        ProviderProfile storage p = providerProfiles[msg.sender];
        if (!p.registered) { p.registered = true; emit ProviderRegistered(msg.sender, name, uri); }
        p.name = name;
        p.uri = uri;
    }
    function setProviderVerified(address provider, bool verified) external onlyOwner {
        if (provider == address(0)) revert ZeroAddress();
        providerProfiles[provider].verified = verified;
        emit ProviderVerified(provider, verified);
    }
    function setRequireVerifiedProviders(bool enabled) external { requireVerifiedProviders[msg.sender] = enabled; emit RequireVerifiedProvidersSet(msg.sender, enabled); }
    function setDelegate(address delegate, bool enabled) external {
        if (delegate == address(0)) revert ZeroAddress();
        delegates[msg.sender][delegate] = enabled;
        emit DelegateUpdated(msg.sender, delegate, enabled);
    }
    function setDefaultRecordVisibility(bool patientOnly) external {
        defaultPatientOnly[msg.sender] = patientOnly;
        emit DefaultRecordVisibilitySet(msg.sender, patientOnly);
    }

    function setDefaultRecordVisibilityFor(address patient, bool patientOnly) external onlyPatientOrDelegate(patient) {
        defaultPatientOnly[patient] = patientOnly;
        emit DefaultRecordVisibilitySet(patient, patientOnly);
    }

    function grantConsent(address provider, bool canAccess, bool canSubmit) external { _setConsent(msg.sender, provider, canAccess, canSubmit, 0, bytes32(0)); }

    function grantConsentWithDetails(address provider, bool canAccess, bool canSubmit, uint64 expiresAt, bytes32 scope) external {
        _setConsent(msg.sender, provider, canAccess, canSubmit, expiresAt, scope);
    }

    function grantConsentFor(address patient, address provider, bool canAccess, bool canSubmit) external onlyPatientOrDelegate(patient) {
        _setConsent(patient, provider, canAccess, canSubmit, 0, bytes32(0));
    }

    function grantConsentWithDetailsFor(
        address patient,
        address provider,
        bool canAccess,
        bool canSubmit,
        uint64 expiresAt,
        bytes32 scope
    ) external onlyPatientOrDelegate(patient) {
        _setConsent(patient, provider, canAccess, canSubmit, expiresAt, scope);
    }

    function revokeConsent(address provider) external { delete consents[msg.sender][provider]; emit ConsentRevoked(msg.sender, provider); }

    function revokeConsentFor(address patient, address provider) external onlyPatientOrDelegate(patient) {
        delete consents[patient][provider];
        emit ConsentRevoked(patient, provider);
    }

    function revokeConsentBatch(address[] calldata providers) external {
        for (uint256 i = 0; i < providers.length; i++) { delete consents[msg.sender][providers[i]]; emit ConsentRevoked(msg.sender, providers[i]); }
    }

    function revokeConsentBatchFor(address patient, address[] calldata providers) external onlyPatientOrDelegate(patient) {
        for (uint256 i = 0; i < providers.length; i++) { delete consents[patient][providers[i]]; emit ConsentRevoked(patient, providers[i]); }
    }

    function _setConsent(address patient, address provider, bool canAccess, bool canSubmit, uint64 expiresAt, bytes32 scope) internal {
        if (provider == address(0)) revert ZeroAddress();
        if (requireVerifiedProviders[patient] && !providerProfiles[provider].verified) revert ProviderNotVerified();
        consents[patient][provider] = Consent(canAccess, canSubmit, expiresAt, scope);
        emit ConsentSet(patient, provider, canAccess, canSubmit, expiresAt, scope);
    }

    function getConsent(address patient, address provider) external view returns (Consent memory c, bool active) {
        c = consents[patient][provider];
        active = true;
        if (requireVerifiedProviders[patient] && !providerProfiles[provider].verified) active = false;
        if (c.expiresAt != 0 && uint256(c.expiresAt) < block.timestamp) active = false;
    }

    function getNextSubmissionNonce(address patient, address provider) external view returns (uint256) { return nonces[patient][provider] + 1; }

    function _isConsentActive(address patient, address provider) internal view returns (Consent memory c) {
        c = consents[patient][provider];
        if (requireVerifiedProviders[patient] && !providerProfiles[provider].verified) revert ProviderNotVerified();
        if (c.expiresAt != 0 && uint256(c.expiresAt) < block.timestamp) revert ConsentInactive();
    }

    function submitRecordHash(address patient, bytes32 dataHash, string calldata recordType, uint256 expectedNonce) public whenNotPaused returns (uint256 id) {
        return _submit(patient, dataHash, bytes32(0), recordType, expectedNonce);
    }

    function submitRecordHashWithMeta(address patient, bytes32 dataHash, bytes32 metaHash, string calldata recordType, uint256 expectedNonce)
        external whenNotPaused returns (uint256 id)
    { return _submit(patient, dataHash, metaHash, recordType, expectedNonce); }

    function submitRecordPlaintext(address patient, string calldata recordPlaintext, string calldata recordType, uint256 expectedNonce)
        external whenNotPaused returns (uint256 id)
    { return _submit(patient, hashRecord(recordPlaintext), bytes32(0), recordType, expectedNonce); }

    function submitRecordPlaintextWithMeta(
        address patient,
        string calldata recordPlaintext,
        string calldata metaPlaintext,
        string calldata recordType,
        uint256 expectedNonce
    ) external whenNotPaused returns (uint256 id) {
        return _submit(patient, hashRecord(recordPlaintext), hashMeta(metaPlaintext), recordType, expectedNonce);
    }

    function _submit(address patient, bytes32 dataHash, bytes32 metaHash, string calldata recordType, uint256 expectedNonce) internal returns (uint256 id) {
        Consent memory c = _isConsentActive(patient, msg.sender);
        if (!c.canSubmit) revert NotAuthorized();
        if (c.scope != bytes32(0) && recordTypeHash(recordType) != c.scope) revert NotAuthorized();

        uint256 next = nonces[patient][msg.sender] + 1;
        if (expectedNonce != next) revert BadNonce();
        nonces[patient][msg.sender] = next;

        id = ++recordCount;
        records[id] = Record({
            id: id,
            patient: patient,
            provider: msg.sender,
            dataHash: dataHash,
            metaHash: metaHash,
            timestamp: uint64(block.timestamp),
            patientOnly: defaultPatientOnly[patient],
            recordType: recordType
        });

        patientRecordIds[patient].push(id);
        patientProviderRecordIds[patient][msg.sender].push(id);
        emit RecordSubmitted(id, patient, msg.sender, dataHash, metaHash, recordType, block.timestamp);
    }

    function setRecordVisibility(uint256 id, bool patientOnly) external {
        if (id == 0 || id > recordCount) revert BadId();
        address patient = records[id].patient;
        if (msg.sender != patient && !delegates[patient][msg.sender]) revert NotPatientOrDelegate();
        records[id].patientOnly = patientOnly;
        emit RecordVisibilityUpdated(id, patientOnly);
    }

    function getRecord(uint256 id) external view returns (Record memory) {
        if (id == 0 || id > recordCount) revert BadId();
        Record memory r = records[id];
        _requireViewAccess(r.patient, id);
        return r;
    }

    function verifyRecord(uint256 id, string calldata recordPlaintext) external view returns (bool) {
        if (id == 0 || id > recordCount) revert BadId();
        Record memory r = records[id];
        _requireViewAccess(r.patient, id);
        return hashRecord(recordPlaintext) == r.dataHash;
    }

    function _requireViewAccess(address patient, uint256 recordId) internal view {
        if (msg.sender == patient || delegates[patient][msg.sender]) return;
        if (recordId != 0 && records[recordId].patientOnly) revert NotAuthorized();

        Consent memory c = _isConsentActive(patient, msg.sender);
        if (!c.canAccess) revert NotAuthorized();
        if (recordId != 0 && c.scope != bytes32(0) && _recordTypeHashMem(records[recordId].recordType) != c.scope) revert NotAuthorized();
    }

    function getPatientRecordCount(address patient) external view returns (uint256) { _requireViewAccess(patient, 0); return patientRecordIds[patient].length; }

    function getPatientRecordIdAt(address patient, uint256 index) external view returns (uint256) {
        _requireViewAccess(patient, 0);
        if (index >= patientRecordIds[patient].length) revert BadIndex();
        return patientRecordIds[patient][index];
    }

    function getPatientProviderRecordCount(address patient, address provider) external view returns (uint256) {
        _requireViewAccess(patient, 0);
        return patientProviderRecordIds[patient][provider].length;
    }

    function getPatientProviderRecordIdAt(address patient, address provider, uint256 index) external view returns (uint256) {
        _requireViewAccess(patient, 0);
        if (index >= patientProviderRecordIds[patient][provider].length) revert BadIndex();
        return patientProviderRecordIds[patient][provider][index];
    }
}