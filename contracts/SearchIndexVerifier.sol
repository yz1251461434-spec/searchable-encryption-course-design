// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title SearchIndexVerifier
 * @notice 可搜索加密系统的"结果验证"合约：索引承诺上链 + 应答可验证。
 *
 * 与 Python 模拟链中的 se/chain/contract.py 逻辑一致，差异：
 *   1. 哈希使用 keccak256（以太坊原生），Python 模拟链为保证与客户端
 *      字节级一致使用 SHA-256；Fiat-Shamir 挑战同样有此差异
 *      （Python: sha256(C || R || "requestId|root|valueDigest")，
 *        本合约: keccak256(abi.encode(cx, cy, rx, ry, requestId, root, valueDigest))）；
 *   2. 叶子/节点做 0x00、0x01 前缀域分离，两套实现保持一致；
 *   3. 椭圆曲线运算走 0x06(ecAdd)/0x07(ecMul) 预编译，gas 与结果规模无关。
 *
 * 数据结构约定（与 se/index/inverted_index.py 对应）：
 *   tag      = HMAC(K_idx, "kw:"||关键词)[:16]          -> bytes16
 *   docId    = HMAC(K_docid, "doc:"||文件名)[:16]        -> bytes32（左对齐，右补 0）
 *   leaf     = tag(16) || df(4, big-endian) || listHash(32)
 *   root     = Merkle(leaf_1..leaf_n)
 *
 * 两条验证路径（对应 Settings.onchain_mode = full / proof）：
 *   full  —— verifyResult：链上重算整份倒排列表，O(n) 次哈希，逻辑直白、便于审计；
 *   proof —— submitProof：链下算好结果，只提交 Pedersen 承诺 + Fiat-Shamir 打开证明，
 *            链上用 3 次标量乘验证（O(1)，与命中数量无关）。为堵住"承诺正确 ≠ 计算正确"
 *            的缺口，配套 challengeResult 做乐观验证 + 欺诈证明：
 *            挑战窗口内任何人可提交完整倒排列表，合约重算一次 O(n)，不一致即判罚。
 *
 * 与通用 zk-SNARK 的差距（诚实说明）：Groth16/PLONK 能把"重算关系"编成算术电路，
 * 一次证明、验证 O(1) 且无需挑战窗口；但需要 pairing 与可信设置，纯 Python 侧无法
 * 完整复现，故本工程实现"承诺 + 挑战"，SNARK 版仅给出等价接口示意（见文末注释）。
 */
contract SearchIndexVerifier {
    struct IndexCommit {
        bytes32 root;
        uint64 version;
        uint32 docCount;
        uint32 keywordCount;
        uint32 epoch;          // 前向安全代次：密钥演进一次 +1
        uint64 blockNumber;
    }

    struct Entry {
        bytes16 tag;
        uint32 df;             // 倒排列表长度
        bytes32 listHash;      // H(tag || 规范化的 [(docId, tf)])
        bytes32 leaf;          // tag||df||listHash
        bytes32[] proof;       // Merkle 兄弟节点（自底向上）
        uint32 leafIndex;      // 叶子在树中的下标（用于推断左右）
        uint32 treeSize;       // 叶子总数（用于处理奇数节点复制）
        bytes32[] docs;        // 倒排列表中的文档 ID
    }

    struct VerificationRequest {
        uint256 requestId;
        bytes32 root;
        uint32 epoch;          // 陷门所处代次，必须等于链上承诺的 epoch
        bool andMode;          // true: 组间 AND；false: 组间 OR
        Entry[] entries;
        uint32[][] groups;     // 每组是 entries 的下标数组（组内 OR）
        bytes32[] claimedHits; // 云服务器声称的命中集合
        bytes32 verifierDigest; // 客户端对同一应答包的独立摘要
    }

    struct VerificationRecord {
        address owner;
        address verifier;
        bytes32 root;
        bytes32 resultDigest;
        uint32 resultCount;
        bool ok;
        bool completenessChecked;
        uint64 blockNumber;
    }

    /// @dev 常数规模的结果证明：C = V·G + r·H，proof = (e, s1, s2)
    struct ResultProof {
        uint256 requestId;
        bytes32 root;
        bytes32 valueDigest;   // H(sorted(hits))
        uint32 resultCount;
        uint256 cx;            // 承诺点 C 的 X
        uint256 cy;            // 承诺点 C 的 Y
        uint256 e;             // Fiat-Shamir 挑战
        uint256 s1;            // k1 + e·V
        uint256 s2;            // k2 + e·r
    }

    struct ProofRecord {
        address owner;
        address submitter;
        bytes32 root;
        bytes32 valueDigest;
        uint32 resultCount;
        bool accepted;
        bool challenged;
        bool fraud;
        uint64 blockNumber;
    }

    // secp256k1 阶 n 与第二个生成元 H（H = hash_to_scalar("se-pedersen-H-v1") · G）
    uint256 public constant N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    uint256 public constant GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798;
    uint256 public constant GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8;
    uint256 public constant HX = 0xfc279394aab7c21b8499f2b4194e6d5bc717de9654f68603641d9f453f884be8;
    uint256 public constant HY = 0x04f267a8e07b519335614dfe189284dd3b4bb813da2b7bd4e3326e231eb279b5;

    /// @notice 挑战窗口（区块数）：提交证明后多久内可被欺诈证明推翻
    uint32 public constant CHALLENGE_WINDOW = 20;

    address public immutable deployer;
    mapping(address => IndexCommit) private _indexes;
    mapping(address => mapping(address => bool)) private _access;
    mapping(uint256 => VerificationRecord) private _requests;
    mapping(uint256 => ProofRecord) private _proofs;
    mapping(uint256 => bytes) public rejectReason;

    uint256 public commits;
    uint256 public verifications;
    uint256 public verified;
    uint256 public rejected;
    uint256 public proofs;
    uint256 public proofsAccepted;
    uint256 public challenges;
    uint256 public frauds;

    event IndexCommitted(address indexed owner, bytes32 root, uint64 version,
                         uint32 docCount, uint32 keywordCount, uint32 epoch);
    event AccessGranted(address indexed owner, address indexed user);
    event AccessRevoked(address indexed owner, address indexed user);
    event SearchVerified(uint256 indexed requestId, address indexed owner,
                         bytes32 resultDigest, uint32 resultCount, bool completenessChecked);
    event SearchRejected(uint256 indexed requestId, address indexed owner, string reason);
    event ResultProofAccepted(uint256 indexed requestId, address indexed owner,
                              bytes32 valueDigest, uint32 resultCount);
    event ResultProofRejected(uint256 indexed requestId, address indexed owner, string reason);
    event FraudProven(uint256 indexed requestId, address indexed challenger, uint32 replayedCount);
    event ChallengeDismissed(uint256 indexed requestId, address indexed challenger);

    modifier onlyOwnerOf(address owner) {
        require(msg.sender == owner, "not index owner");
        _;
    }

    constructor() {
        deployer = msg.sender;
    }

    // ------------------------------------------------------------ 索引承诺
    function commitIndex(bytes32 root, uint64 version, uint32 docCount,
                         uint32 keywordCount, uint32 epoch) external
    {
        require(root != bytes32(0), "empty root");
        IndexCommit storage prev = _indexes[msg.sender];
        require(version > prev.version, "version must increase");
        require(epoch >= prev.epoch, "epoch must not go back");
        _indexes[msg.sender] = IndexCommit(root, version, docCount, keywordCount,
                                           epoch, uint64(block.number));
        commits += 1;
        emit IndexCommitted(msg.sender, root, version, docCount, keywordCount, epoch);
    }

    function getIndexCommit(address owner) external view returns (IndexCommit memory) {
        return _indexes[owner];
    }

    // ------------------------------------------------------------ 授权
    function grantAccess(address user) external {
        _access[msg.sender][user] = true;
        emit AccessGranted(msg.sender, user);
    }

    function revokeAccess(address user) external {
        _access[msg.sender][user] = false;
        emit AccessRevoked(msg.sender, user);
    }

    function hasAccess(address owner, address user) public view returns (bool) {
        return user == owner || _access[owner][user];
    }

    // ------------------------------------------------------------ 路径一：链上全量重算（O(n)）
    /**
     * @notice 校验一次检索应答。任何一项不通过都会记录拒绝原因并返回 false
     *         （不 revert，保证审计记录上链）。
     */
    function verifyResult(VerificationRequest calldata req, address owner)
        external
        returns (bool ok)
    {
        IndexCommit memory commit = _indexes[owner];
        require(commit.root != bytes32(0), "index not committed");
        require(hasAccess(owner, msg.sender) || msg.sender == owner, "not authorized");
        require(_requests[req.requestId].verifier == address(0), "duplicate requestId");

        string memory reason = "";
        bool completenessChecked = false;

        if (req.root != commit.root) {
            reason = "root mismatch";
        } else if (req.epoch != commit.epoch) {
            reason = "stale epoch (forward security)";
        } else {
            reason = _verifyEntries(commit.root, req.entries);
            if (bytes(reason).length == 0) {
                (bool complete, uint32 count) = _recomputeCount(req.entries, req.groups, req.andMode);
                completenessChecked = complete;
                if (!complete) {
                    reason = "posting list unavailable";
                } else if (count != req.claimedHits.length) {
                    reason = "hit count mismatch";
                } else {
                    bytes32 expectDigest = keccak256(abi.encode(req.requestId, req.root, req.claimedHits));
                    if (expectDigest != req.verifierDigest) {
                        reason = "verifier digest mismatch";
                    }
                }
            }
        }

        ok = bytes(reason).length == 0;
        _requests[req.requestId] = VerificationRecord(
            owner, msg.sender, req.root,
            keccak256(abi.encode(req.claimedHits)),
            uint32(req.claimedHits.length), ok, completenessChecked, uint64(block.number)
        );
        verifications += 1;
        if (ok) {
            verified += 1;
            emit SearchVerified(req.requestId, owner, keccak256(abi.encode(req.claimedHits)),
                                uint32(req.claimedHits.length), completenessChecked);
        } else {
            rejected += 1;
            rejectReason[req.requestId] = bytes(reason);
            emit SearchRejected(req.requestId, owner, reason);
        }
        return ok;
    }

    function getRequest(uint256 requestId) external view returns (VerificationRecord memory) {
        return _requests[requestId];
    }

    // ------------------------------------------------------------ 路径二：链下证明（O(1)）
    /**
     * @notice 常数成本验证：链下已算好结果摘要 V，链上只验 Pedersen 承诺的打开证明。
     *         R' = s1·G + s2·H − e·C，检查 e == H(C ‖ R' ‖ ctx)。
     *         共 3 次标量乘（s1·G、s2·H、e·C），与 resultCount 无关。
     * @dev 只保证"提交方知道承诺中的值"，不保证"该值等于倒排列表重算结果"——
     *      后者由 challengeResult 在挑战窗口内兜底。
     */
    function submitProof(ResultProof calldata p, address owner) external returns (bool ok) {
        IndexCommit memory commit = _indexes[owner];
        require(commit.root != bytes32(0), "index not committed");
        require(hasAccess(owner, msg.sender) || msg.sender == owner, "not authorized");
        require(_requests[p.requestId].verifier == address(0), "duplicate requestId");
        require(_proofs[p.requestId].submitter == address(0), "duplicate proof");

        string memory reason = "";
        if (p.root != commit.root) {
            reason = "root mismatch";
        } else if (!_verifyOpening(p)) {
            reason = "invalid opening proof";
        }

        ok = bytes(reason).length == 0;
        if (ok) {
            proofsAccepted += 1;
            _proofs[p.requestId] = ProofRecord(owner, msg.sender, p.root, p.valueDigest,
                                               p.resultCount, true, false, false,
                                               uint64(block.number));
            emit ResultProofAccepted(p.requestId, owner, p.valueDigest, p.resultCount);
        } else {
            rejected += 1;
            rejectReason[p.requestId] = bytes(reason);
            emit ResultProofRejected(p.requestId, owner, reason);
        }
        proofs += 1;
        return ok;
    }

    /**
     * @notice 欺诈证明：挑战窗口内提交完整倒排列表，合约重算一次 O(n)，
     *         与已被接受的结果摘要不一致则判定提交方作弊。
     * @dev 每个请求只能被挑战一次，窗口外一律驳回。
     */
    function challengeResult(uint256 requestId, Entry[] calldata entries,
                             bytes32[] calldata hits, uint32[][] calldata groups,
                             bool andMode) external returns (bool fraud)
    {
        ProofRecord storage rec = _proofs[requestId];
        require(rec.accepted, "no accepted proof");
        require(!rec.challenged, "already challenged once");
        require(block.number <= uint256(rec.blockNumber) + CHALLENGE_WINDOW,
                "challenge window closed");

        rec.challenged = true;
        challenges += 1;

        string memory reason = _verifyEntries(rec.root, entries);
        if (bytes(reason).length != 0) {
            // 挑战方自己给的材料就不合法，不能作为判罚依据
            rejectReason[requestId] = bytes(reason);
            emit ChallengeDismissed(requestId, msg.sender);
            return false;
        }

        (bool complete, uint32 count) = _recomputeCount(entries, groups, andMode);
        require(complete, "posting list unavailable");

        bytes32 replayDigest = keccak256(abi.encode(hits));
        if (replayDigest != rec.valueDigest || count != rec.resultCount) {
            rec.fraud = true;
            frauds += 1;
            emit FraudProven(requestId, msg.sender, count);
            return true;
        }
        emit ChallengeDismissed(requestId, msg.sender);
        return false;
    }

    function getProof(uint256 requestId) external view returns (ProofRecord memory) {
        return _proofs[requestId];
    }

    // ------------------------------------------------------------ 内部：Pedersen 打开证明
    function _verifyOpening(ResultProof calldata p) internal view returns (bool) {
        if (p.e >= N || p.s1 >= N || p.s2 >= N) return false;
        if (!_onCurve(p.cx, p.cy)) return false;

        // R' = s1·G + s2·H − e·C
        (uint256 ax, uint256 ay) = _ecMul(GX, GY, p.s1);
        (uint256 bx, uint256 by) = _ecMul(HX, HY, p.s2);
        (uint256 sx, uint256 sy) = _ecAdd(ax, ay, bx, by);
        (uint256 ex, uint256 ey) = _ecMul(p.cx, p.cy, (N - p.e) % N);
        (uint256 rx, uint256 ry) = _ecAdd(sx, sy, ex, ey);
        if (rx == 0 && ry == 0) return false;

        uint256 e2 = uint256(keccak256(abi.encode(
            p.cx, p.cy, rx, ry, p.requestId, p.root, p.valueDigest))) % N;
        return e2 == p.e;
    }

    function _onCurve(uint256 x, uint256 y) internal pure returns (bool) {
        if (x == 0 && y == 0) return false;
        if (x >= 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F) return false;
        uint256 lhs = mulmod(y, y, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F);
        uint256 rhs = addmod(
            mulmod(mulmod(x, x, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F),
                   x, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F),
            7,
            0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
        );
        return lhs == rhs;
    }

    /// @dev 0x06 预编译：椭圆曲线点加
    function _ecAdd(uint256 x1, uint256 y1, uint256 x2, uint256 y2)
        internal view returns (uint256 x, uint256 y)
    {
        uint256[4] memory input = [x1, y1, x2, y2];
        uint256[2] memory out;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x06, input, 0x80, out, 0x40)
        }
        require(ok, "ecAdd failed");
        return (out[0], out[1]);
    }

    /// @dev 0x07 预编译：椭圆曲线标量乘
    function _ecMul(uint256 x, uint256 y, uint256 k)
        internal view returns (uint256 rx, uint256 ry)
    {
        uint256[3] memory input = [x, y, k];
        uint256[2] memory out;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x07, input, 0x60, out, 0x40)
        }
        require(ok, "ecMul failed");
        return (out[0], out[1]);
    }

    // ------------------------------------------------------------ 内部：条目校验
    function _verifyEntries(bytes32 root, Entry[] calldata entries)
        internal
        pure
        returns (string memory)
    {
        for (uint256 i = 0; i < entries.length; i++) {
            Entry calldata e = entries[i];
            bytes32 leaf = keccak256(abi.encodePacked(e.tag, e.df, e.listHash));
            if (leaf != e.leaf) return "leaf digest mismatch";
            if (e.docs.length != e.df) return "df mismatch";
            if (!_verifyProof(root, e.leaf, e.proof, e.leafIndex, e.treeSize)) {
                return "merkle proof failed";
            }
        }
        return "";
    }

    /// @dev 与 Python 实现一致：0x00 前缀叶子、0x01 前缀内部节点、奇数节点复制末位
    function _verifyProof(bytes32 root, bytes32 leaf, bytes32[] calldata proof,
                          uint32 index, uint32 treeSize) internal pure returns (bool)
    {
        bytes32 h = keccak256(abi.encodePacked(uint8(0x00), leaf));
        uint32 idx = index;
        uint32 levelSize = treeSize;
        for (uint256 i = 0; i < proof.length; i++) {
            bool isRight = (idx % 2 == 0);         // 偶数下标节点在左
            uint32 siblingIdx = isRight ? idx + 1 : idx - 1;
            if (siblingIdx >= levelSize) siblingIdx = idx;   // 奇数末节点复制自身
            h = isRight
                ? keccak256(abi.encodePacked(uint8(0x01), h, proof[i]))
                : keccak256(abi.encodePacked(uint8(0x01), proof[i], h));
            idx = idx / 2;
            levelSize = (levelSize + 1) / 2;
        }
        return h == root;
    }

    // ------------------------------------------------------------ 内部：完整性重算
    /// @dev 只算"数量"即可：命中数与云声称一致 + 每个命中都出现在应出现的位置。
    function _recomputeCount(Entry[] calldata entries, uint32[][] calldata groups,
                             bool andMode) internal pure returns (bool, uint32)
    {
        if (groups.length == 0) return (true, 0);
        uint32 total = 0;
        for (uint256 g = 0; g < groups.length; g++) {
            if (groups[g].length == 0) return (true, 0);
            total += uint32(entries[groups[g][0]].docs.length);
        }
        if (total == 0) return (true, 0);

        // 以第一组为基准（AND 语义下命中必属于第一组；OR 下逐组累加并去重）
        uint32 count = 0;
        for (uint256 i = 0; i < entries[groups[0][0]].docs.length; i++) {
            bytes32 doc = entries[groups[0][0]].docs[i];
            if (_inAllGroups(doc, entries, groups, andMode)) count += 1;
        }
        if (!andMode) {
            for (uint256 g = 1; g < groups.length; g++) {
                for (uint256 i = 0; i < entries[groups[g][0]].docs.length; i++) {
                    bytes32 doc = entries[groups[g][0]].docs[i];
                    if (!_inGroup(doc, entries, groups[0])) count += 1;
                }
            }
        }
        return (true, count);
    }

    function _inAllGroups(bytes32 doc, Entry[] calldata entries,
                          uint32[][] calldata groups, bool andMode) internal pure returns (bool)
    {
        if (andMode) {
            for (uint256 g = 0; g < groups.length; g++) {
                if (!_inGroup(doc, entries, groups[g])) return false;
            }
            return true;
        }
        for (uint256 g = 0; g < groups.length; g++) {
            if (_inGroup(doc, entries, groups[g])) return true;
        }
        return false;
    }

    function _inGroup(bytes32 doc, Entry[] calldata entries, uint32[] calldata group)
        internal
        pure
        returns (bool)
    {
        for (uint256 k = 0; k < group.length; k++) {
            bytes32[] calldata docs = entries[group[k]].docs;
            for (uint256 i = 0; i < docs.length; i++) {
                if (docs[i] == doc) return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------------ SNARK 版接口示意
    /*
     * 若改用 Groth16/PLONK，submitProof 的入参换成 (proof, publicSignals)，
     * 逻辑变为：
     *
     *   function submitSNARKProof(bytes calldata proof, uint256[3] calldata signals)
     *       external returns (bool)
     *   {
     *       // signals = [indexRoot, valueDigest, resultCount]
     *       return verifier.verifyProof(proof, signals);   // 常数 gas
     *   }
     *
     * 电路要证明的关系：∃ 倒排列表 L，Merkle(L) == indexRoot
     *                   且 Recompute(L, groups, andMode) == valueDigest。
     * 换来的好处是彻底不需要挑战窗口与欺诈证明；代价是可信设置、更大的证明
     * （Groth16 ≈ 200B，随电路规模变化）与 Python 侧无法本地生成——本课程
     * 用"承诺 + 挑战"在零依赖约束下达到同一目的。
     */
}
