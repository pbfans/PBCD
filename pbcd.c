/* ============================================================================
 *  pbcd.c  --  PowerBASIC "PBCD" 资源压缩/解压（解密/加密）算法
 *
 *  逆向自 PBEDIT.EXE (PowerBASIC IDE)，原始函数：
 *      解压过程 sub_28594D  @ VA 0x28594D （RVA 0x8594D，文件偏移 0x84D4D）
 *      取位过程 sub_285F18  @ VA 0x285F18
 *
 *  本文件把 IDA 输出中"变量满天飞"的寄存器级代码，重写为：
 *      - 有名字的结构体：PBCD_BITRD / PBCD_BITWR / PBCD_TREE
 *      - 有名字的字段：node_value[] / child_one[] / child_zero[]
 *      - 分层的三个函数：读头部 -> 建树 -> 走树输出
 *      - 方向一的解码（解密）与方向二的编码（加密，精确逆运算）
 *
 *  文件布局（13 字节头 + 位流）：
 *      偏移 0  : 'P' 'B' 'C' 'D'          魔数，区分资源类型
 *      偏移 4  : flag                      (原程序读入后未使用，恒为 1)
 *      偏移 5  : uncompressed_size  4 字节 小端   解压后字节数
 *      偏移 9  : last_node          2 字节 小端   = 节点总数 - 1（下标 0..last）
 *      偏移 11 : root_node          2 字节 小端   解码起始节点下标
 *      偏移 13 : bit stream（MSB first，每字节高位先出）
 *
 *  位流内容 = 先"节点表"（逐节点序列化二叉树），再"数据区"（每字节的码字）。
 *  节点表每条记录：
 *      1 bit = 1 -> 叶子：后续 8 bit，bit j (j=0..7) 依次表示值 2^j（即值按低位先写）
 *      1 bit = 0 -> 内部：后续依次
 *                     1 bit 是否有"1 分支"，有则 9 bit（2^j, j=0..8）子节点下标
 *                     1 bit 是否有"0 分支"，有则 9 bit 子节点下标
 *  遍历时：读到 bit=1 走 child_one，bit=0 走 child_zero；
 *          节点值 < 256 即为叶子（输出该字节），否则继续下钻。
 *
 *  编译：  gcc -O2 -Wall -o pbcd pbcd.c
 *  用法：  pbcd -d input.bin output.bin      解压（解密 1 个资源）
 *          pbcd -e input.bin output.bin      压缩（加密，生成同格式 PBCD 块）
 *          pbcd -t                           自测（往返一致性）
 *                                            -a 提取所有类型（含图标、版本信息等）
 *                                            -g 把 UTF-8 文本自动转成 GBK(936)，仅 Windows 构建有效
 * ==========================================================================*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#if defined(_WIN32)
#include <direct.h>
#include <sys/stat.h>
/* MinGW-w64 / MSVC 的 _stat 要的是 struct _stat，不是 struct stat，
   两者大小都不同，必须按平台取正确的那一个 */
typedef struct _stat PB_STAT_T;
#define PB_MKDIR(p)   _mkdir(p)
#define PB_STAT(p,s)  _stat((p), (s))
#define PB_ISDIR(m)   (((m) & _S_IFDIR) != 0)
#else
#include <sys/stat.h>
#include <sys/types.h>
typedef struct stat PB_STAT_T;
#define PB_MKDIR(p)   mkdir((p), 0777)
#define PB_STAT(p,s)  stat((p), (s))
#define PB_ISDIR(m)   S_ISDIR(m)
#endif

/* ---------------------------------------------------------------------------
 * 0. 常量与返回码
 * -------------------------------------------------------------------------*/
#define PBCD_HEADER_SIZE   13
#define PBCD_MAGIC         "PBCD"
#define PBCD_MAX_NODES     512     /* 原程序节点表是 Arr1(512)/Arr8(512)/Arr10(512) */
#define PBCD_MAX_SYMBOLS   256     /* 叶子值是 1 个字节 */
#define PBCD_INTERNAL      256     /* 内部节点标记，对应原码里的 "Arr1(i) = 0x100" */
#define PBCD_CHILD_BITS    9       /* 子节点下标宽度：0..511 */
#define PBCD_PATH_MAX      600     /* 路径缓冲区长度 */

typedef enum {
    PBCD_OK = 0,
    PBCD_ERR_ARG,          /* 参数为空 */
    PBCD_ERR_MAGIC,        /* 不是 PBCD 资源（魔数不符） */
    PBCD_ERR_TRUNCATED,    /* 位流提前结束 */
    PBCD_ERR_BAD_TREE,     /* 节点表非法：下标越界 / 缺分支 / 非叶子非内部 */
    PBCD_ERR_NOMEM,        /* 内存不足 */
    PBCD_ERR_TOO_BIG       /* 节点数超过 512 上限 */
} pbcd_status;

static const char *pbcd_strerror(pbcd_status s)
{
    switch (s) {
    case PBCD_OK:            return "ok";
    case PBCD_ERR_ARG:       return "null argument";
    case PBCD_ERR_MAGIC:     return "not a PBCD block (bad magic)";
    case PBCD_ERR_TRUNCATED: return "bit stream truncated";
    case PBCD_ERR_BAD_TREE:  return "invalid node table";
    case PBCD_ERR_NOMEM:     return "out of memory";
    case PBCD_ERR_TOO_BIG:   return "node count exceeds 512";
    }
    return "unknown";
}

/* ---------------------------------------------------------------------------
 * 1. 位读取器：对应 sub_285F18（Var_1=剩余位数，Var_9=当前字节，Var_8=指针）
 *    语义完全一致：MSB 先出；字节用尽才取下一个；返回 0/1。
 * -------------------------------------------------------------------------*/
typedef struct {
    const uint8_t *buf;
    size_t         size;      /* 位流字节数（不含 13 字节头） */
    size_t         pos;       /* 下一个待取字节 */
    uint32_t       cur;       /* 当前字节（原 Var_9） */
    int            bits_left; /* 剩余可用位数（原 Var_1），-1 表示无缓存 */
} PBCD_BITRD;

static void bitrd_init(PBCD_BITRD *r, const uint8_t *buf, size_t size)
{
    r->buf = buf;
    r->size = size;
    r->pos = 0;
    r->cur = 0;
    r->bits_left = -1;          /* 原码：word_2BBBC0 = -1 */
}

/* 取 1 位；返回 0/1，失败返回 -1 */
static int bitrd_get(PBCD_BITRD *r)
{
    if (r->bits_left < 0) {                 /* if (Var_1 < 0) 则取新字节 */
        if (r->pos >= r->size)
            return -1;
        r->cur = r->buf[r->pos++];
        r->bits_left = 7;                   /* Var_1 = 7 */
    }
    {
        int bit = (int)((r->cur >> r->bits_left) & 1u);  /* cur & 2^Var_1 */
        r->bits_left--;                                  /* Var_1--        */
        return bit;
    }
}

/* 读 n 位，按"低位先出"拼成一个数（对应原码 for j.. if bit then += 2^j） */
static int bitrd_get_le(PBCD_BITRD *r, int n, uint32_t *out)
{
    uint32_t v = 0;
    int i;
    for (i = 0; i < n; i++) {
        int b = bitrd_get(r);
        if (b < 0) return -1;
        if (b) v |= (1u << i);
    }
    *out = v;
    return 0;
}

/* ---------------------------------------------------------------------------
 * 2. 位写入器：解码器的精确逆运算，MSB 先写，尾部补 0 对齐到字节
 * -------------------------------------------------------------------------*/
typedef struct {
    uint8_t *buf;
    size_t   cap;      /* 容量（字节） */
    size_t   len;      /* 已写字节数 */
    uint32_t cur;      /* 正在拼装的字节 */
    int      filled;   /* 已填位数 0..7 */
    int      overflow;
} PBCD_BITWR;

static void bitwr_init(PBCD_BITWR *w, uint8_t *buf, size_t cap)
{
    w->buf = buf; w->cap = cap; w->len = 0;
    w->cur = 0; w->filled = 0; w->overflow = 0;
}

static void bitwr_flush_byte(PBCD_BITWR *w)
{
    if (w->len < w->cap) w->buf[w->len++] = (uint8_t)w->cur;
    else                 w->overflow = 1;
}

static void bitwr_put(PBCD_BITWR *w, int bit)
{
    w->cur = (w->cur << 1) | (uint32_t)(bit & 1);
    if (++w->filled == 8) { bitwr_flush_byte(w); w->filled = 0; w->cur = 0; }
}

/* 写 n 位，低位先出（对应解码器 bitrd_get_le） */
static void bitwr_put_le(PBCD_BITWR *w, uint32_t v, int n)
{
    int i;
    for (i = 0; i < n; i++) bitwr_put(w, (int)((v >> i) & 1u));
}

static void bitwr_finish(PBCD_BITWR *w)
{
    while (w->filled != 0) bitwr_put(w, 0);
}

/* ---------------------------------------------------------------------------
 * 3. 树：三个平行数组，等价于原程序的 Arr1 / Arr8 / Arr10
 *      node_value [i] : 0..255 = 叶子字节值；PBCD_INTERNAL = 内部节点
 *      child_one  [i] : bit=1 时走向的节点（原 Arr8）
 *      child_zero [i] : bit=0 时走向的节点（原 Arr10）
 *    不存在的分支置 PBCD_NO_CHILD。
 * -------------------------------------------------------------------------*/
#define PBCD_NO_CHILD  (-1)

typedef struct {
    int  node_value[PBCD_MAX_NODES];
    int  child_one[PBCD_MAX_NODES];
    int  child_zero[PBCD_MAX_NODES];
    int  last_node;      /* 节点总数 - 1 */
    int  root_node;
} PBCD_TREE;

/* 读节点表建树（对应 0x285BC0..0x285D9D 的"循环构造解码表"） */
static pbcd_status pbcd_read_tree(PBCD_BITRD *rd, PBCD_TREE *t, int last_node, int root_node)
{
    int i;

    if (last_node < 0 || last_node >= PBCD_MAX_NODES)
        return PBCD_ERR_TOO_BIG;

    memset(t, 0, sizeof(*t));
    t->last_node = last_node;
    t->root_node = root_node;

    for (i = 0; i <= last_node; i++) {
        int is_leaf = bitrd_get(rd);
        if (is_leaf < 0) return PBCD_ERR_TRUNCATED;

        if (is_leaf) {                       /* ---- 叶子：8 位字节值 ---- */
            uint32_t v;
            if (bitrd_get_le(rd, 8, &v) < 0) return PBCD_ERR_TRUNCATED;
            t->node_value[i] = (int)v;       /* 0..255 */
            t->child_one[i]  = PBCD_NO_CHILD;
            t->child_zero[i] = PBCD_NO_CHILD;
        } else {                             /* ---- 内部节点 ---- */
            int has_one, has_zero;
            uint32_t v;

            t->node_value[i] = PBCD_INTERNAL;
            t->child_one[i] = t->child_zero[i] = PBCD_NO_CHILD;

            has_one = bitrd_get(rd);
            if (has_one < 0) return PBCD_ERR_TRUNCATED;
            if (has_one) {
                if (bitrd_get_le(rd, PBCD_CHILD_BITS, &v) < 0) return PBCD_ERR_TRUNCATED;
                t->child_one[i] = (int)v;
            }

            has_zero = bitrd_get(rd);
            if (has_zero < 0) return PBCD_ERR_TRUNCATED;
            if (has_zero) {
                if (bitrd_get_le(rd, PBCD_CHILD_BITS, &v) < 0) return PBCD_ERR_TRUNCATED;
                t->child_zero[i] = (int)v;
            }
        }
    }

    if (root_node < 0 || root_node > last_node)
        return PBCD_ERR_BAD_TREE;

    return PBCD_OK;
}

/* ---------------------------------------------------------------------------
 * 4. 解压（解密）：输入完整 PBCD 块，输出解压数据
 *    对应 sub_28594D 主体
 * -------------------------------------------------------------------------*/
pbcd_status pbcd_decompress(const uint8_t *in, size_t in_size,
                            uint8_t **out, size_t *out_size)
{
    PBCD_BITRD rd;
    PBCD_TREE  tree;
    uint32_t   out_len;
    int        last_node, root_node;
    uint8_t   *dst;
    size_t     produced = 0;

    if (!in || !out || !out_size) return PBCD_ERR_ARG;
    *out = NULL; *out_size = 0;

    if (in_size < PBCD_HEADER_SIZE)              return PBCD_ERR_TRUNCATED;
    if (memcmp(in, PBCD_MAGIC, 4) != 0)          return PBCD_ERR_MAGIC;

    /* in[4] = flag，原程序读入后未参与运算 */
    out_len   = (uint32_t)in[5] | ((uint32_t)in[6] << 8)
              | ((uint32_t)in[7] << 16) | ((uint32_t)in[8] << 24);
    last_node = (int)(in[9] | (in[10] << 8));
    root_node = (int)(in[11] | (in[12] << 8));

    dst = (uint8_t *)malloc(out_len ? out_len : 1);
    if (!dst) return PBCD_ERR_NOMEM;

    bitrd_init(&rd, in + PBCD_HEADER_SIZE, in_size - PBCD_HEADER_SIZE);

    {
        pbcd_status st = pbcd_read_tree(&rd, &tree, last_node, root_node);
        if (st != PBCD_OK) { free(dst); return st; }
    }

    while (produced < out_len) {
        int node = tree.root_node;
        int depth = 0;

        for (;;) {
            int bit = bitrd_get(&rd);
            int next;

            if (bit < 0) { free(dst); return PBCD_ERR_TRUNCATED; }
            if (++depth > PBCD_MAX_NODES) { free(dst); return PBCD_ERR_BAD_TREE; }  /* 防环 */

            next = bit ? tree.child_one[node] : tree.child_zero[node];
            if (next < 0 || next > tree.last_node) { free(dst); return PBCD_ERR_BAD_TREE; }

            node = next;
            if (tree.node_value[node] != PBCD_INTERNAL) {
                dst[produced++] = (uint8_t)tree.node_value[node];
                break;
            }
        }
    }

    *out = dst;
    *out_size = out_len;
    return PBCD_OK;
}

/* ---------------------------------------------------------------------------
 * 5. 压缩（加密）：解压的逆运算
 *      (a) 统计频次 -> 建 Huffman 树（保证码字最短）
 *      (b) 编号：叶子按字节值升序 0..L-1，内部节点 L..2L-2（顺序随意，
 *          解码器只认下标一致性，不要求"父先子后"）
 *      (c) 序列化节点表 + 数据码字，写出 13 字节头
 * -------------------------------------------------------------------------*/

/* 临时树节点：权重 + 左右孩子 + 父节点（仅用于打码字） */
typedef struct {
    uint32_t weight;
    int      sym;        /* >=0 表示叶子（字节值），-1 表示内部节点 */
    int      left;       /* bit=0 分支 */
    int      right;      /* bit=1 分支 */
    int      parent;
    int      index;      /* 最终写入文件的节点下标 */
    uint32_t code;       /* 码字，MSB 对齐到 code_len 位 */
    int      code_len;
} PBCD_HNODE;

/* 简单选择法取两个最小权重（n <= 512，O(n^2) 足够，胜在可读） */
static void pbcd_pick_min2(PBCD_HNODE *h, int n, int *pi, int *pj)
{
    int a = -1, b = -1, i;
    for (i = 0; i < n; i++) {
        if (h[i].parent != -1) continue;                  /* 已被合并 */
        if (a < 0 || h[i].weight < h[a].weight ||
            (h[i].weight == h[a].weight && h[i].sym >= 0 && h[a].sym < 0)) a = i;
    }
    for (i = 0; i < n; i++) {
        if (h[i].parent != -1 || i == a) continue;
        if (b < 0 || h[i].weight < h[b].weight ||
            (h[i].weight == h[b].weight && h[i].sym >= 0 && h[b].sym < 0)) b = i;
    }
    *pi = a; *pj = b;
}

/* 递归给码字：bit=1 -> right，bit=0 -> left（与解码器一致） */
static void pbcd_assign_codes(PBCD_HNODE *h, int node, uint32_t code, int depth)
{
    if (h[node].sym >= 0) {
        h[node].code = code;
        h[node].code_len = depth;
        return;
    }
    pbcd_assign_codes(h, h[node].left,  code << 1,        depth + 1);
    pbcd_assign_codes(h, h[node].right, (code << 1) | 1u, depth + 1);
}

pbcd_status pbcd_compress(const uint8_t *in, size_t in_size,
                          uint8_t **out, size_t *out_size)
{
    uint32_t   freq[PBCD_MAX_SYMBOLS];
    PBCD_HNODE h[PBCD_MAX_NODES];
    int        leaf_of_sym[PBCD_MAX_SYMBOLS];
    int        node_at_index[PBCD_MAX_NODES];   /* 下标 -> 临时节点序号 */
    int        n_leaf = 0, n_node = 0, i, root, last_node;
    size_t     need, bits;
    uint8_t   *buf;
    PBCD_BITWR wr;

    if (!in || !out || !out_size) return PBCD_ERR_ARG;
    *out = NULL; *out_size = 0;

    /* ---- (a1) 统计频次 ---- */
    memset(freq, 0, sizeof(freq));
    for (i = 0; i < (int)in_size; i++) freq[in[i]]++;

    /* ---- (a2) 建叶子节点 ----
     * 只有 1 种字节（或空数据）时，Huffman 树会退化成单节点，
     * 而解码器要求"内部节点必须有两条分支"，因此补一个权重 0 的伙伴叶子。 */
    memset(h, 0, sizeof(h));
    for (i = 0; i < PBCD_MAX_SYMBOLS; i++) {
        if (freq[i] == 0) continue;
        h[n_node].weight = freq[i];
        h[n_node].sym    = i;
        h[n_node].left   = h[n_node].right = h[n_node].parent = -1;
        leaf_of_sym[i]   = n_node;
        n_node++;
    }
    if (n_node == 0) {                       /* 空输入：造两片假叶子 */
        int s;
        for (s = 0; s < 2; s++) {
            h[n_node].weight = 0;
            h[n_node].sym    = s;
            h[n_node].left   = h[n_node].right = h[n_node].parent = -1;
            leaf_of_sym[s]   = n_node;
            n_node++;
        }
    } else if (n_node == 1) {                /* 单一字节：补伙伴叶子 */
        int dummy;
        for (dummy = 0; dummy < PBCD_MAX_SYMBOLS; dummy++)
            if (freq[dummy] == 0) break;
        h[n_node].weight = 0;
        h[n_node].sym    = dummy;
        h[n_node].left   = h[n_node].right = h[n_node].parent = -1;
        leaf_of_sym[dummy] = n_node;
        n_node++;
    }
    n_leaf = n_node;

    /* ---- (a3) 反复合并最小两权，构造满二叉树 ---- */
    while (1) {
        int a, b;
        pbcd_pick_min2(h, n_node, &a, &b);
        if (b < 0) { root = a; break; }      /* 只剩一棵树 */
        if (n_node >= PBCD_MAX_NODES) return PBCD_ERR_TOO_BIG;
        h[n_node].weight = h[a].weight + h[b].weight;
        h[n_node].sym    = -1;
        h[n_node].left   = a;                /* bit=0 分支 */
        h[n_node].right  = b;                /* bit=1 分支 */
        h[n_node].parent = -1;
        h[a].parent = h[b].parent = n_node;
        n_node++;
    }
    last_node = n_node - 1;
    if (n_node > PBCD_MAX_NODES) return PBCD_ERR_TOO_BIG;

    /* ---- (b) 编号：叶子按字节值升序 0..，内部节点接在其后 ---- */
    {
        int next_leaf = 0, next_internal = n_leaf;
        for (i = 0; i < n_node; i++) h[i].index = -1;
        for (i = 0; i < PBCD_MAX_SYMBOLS; i++) {
            if (freq[i] == 0) continue;
            h[leaf_of_sym[i]].index = next_leaf++;
        }
        if (next_leaf < n_leaf) {            /* 补齐空输入/单字节的假叶子 */
            for (i = 0; i < n_leaf; i++)
                if (h[i].index < 0) h[i].index = next_leaf++;
        }
        for (i = 0; i < n_node; i++)
            if (h[i].sym < 0) h[i].index = next_internal++;
    }

    /* ---- (c) 打码字 ---- */
    pbcd_assign_codes(h, root, 0, 0);

    /* 建"下标 -> 节点"反查表，序列化与位流长度估算都靠它，避免反复线性搜索 */
    for (i = 0; i <= last_node; i++) node_at_index[i] = -1;
    for (i = 0; i < n_node; i++)     node_at_index[h[i].index] = i;

    /* ---- 精确估算位流长度：节点表 + 每个字节的码长 ---- */
    bits = 0;
    for (i = 0; i <= last_node; i++) {
        int node = node_at_index[i];
        bits += (h[node].sym >= 0) ? (1 + 8)
                                   : (1 + (1 + PBCD_CHILD_BITS) * 2);
    }
    for (i = 0; i < (int)in_size; i++)
        bits += (size_t)h[leaf_of_sym[in[i]]].code_len;

    need = PBCD_HEADER_SIZE + (bits + 7) / 8;
    buf = (uint8_t *)malloc(need);
    if (!buf) return PBCD_ERR_NOMEM;

    /* ---- 写 13 字节头 ---- */
    memcpy(buf, PBCD_MAGIC, 4);
    buf[4]  = 1;                              /* flag，解压时不使用 */
    buf[5]  = (uint8_t)( in_size        & 0xFF);
    buf[6]  = (uint8_t)((in_size >>  8) & 0xFF);
    buf[7]  = (uint8_t)((in_size >> 16) & 0xFF);
    buf[8]  = (uint8_t)((in_size >> 24) & 0xFF);
    buf[9]  = (uint8_t)( last_node       & 0xFF);
    buf[10] = (uint8_t)((last_node >> 8) & 0xFF);
    buf[11] = (uint8_t)( h[root].index   & 0xFF);
    buf[12] = (uint8_t)((h[root].index >> 8) & 0xFF);

    /* ---- 按 index 顺序序列化节点表 ---- */
    bitwr_init(&wr, buf + PBCD_HEADER_SIZE, need - PBCD_HEADER_SIZE);
    for (i = 0; i <= last_node; i++) {
        int node = node_at_index[i];

        if (h[node].sym >= 0) {                      /* 叶子 */
            bitwr_put(&wr, 1);
            bitwr_put_le(&wr, (uint32_t)h[node].sym, 8);
        } else {                                     /* 内部节点 */
            bitwr_put(&wr, 0);
            bitwr_put(&wr, 1);                       /* 有 1 分支 */
            bitwr_put_le(&wr, (uint32_t)h[h[node].right].index, PBCD_CHILD_BITS);
            bitwr_put(&wr, 1);                       /* 有 0 分支 */
            bitwr_put_le(&wr, (uint32_t)h[h[node].left ].index, PBCD_CHILD_BITS);
        }
    }

    /* ---- 数据区：按码字逐位写出（MSB 先） ---- */
    for (i = 0; i < (int)in_size; i++) {
        PBCD_HNODE *lf = &h[leaf_of_sym[in[i]]];
        int b;
        for (b = lf->code_len - 1; b >= 0; b--)
            bitwr_put(&wr, (int)((lf->code >> b) & 1u));
    }
    bitwr_finish(&wr);

    if (wr.overflow) { free(buf); return PBCD_ERR_TOO_BIG; }

    *out = buf;
    *out_size = PBCD_HEADER_SIZE + wr.len;
    return PBCD_OK;
}

/* ===========================================================================
 * 6. 文件读写与通用小工具
 * =========================================================================*/
static uint8_t *read_file(const char *path, size_t *size)
{
    FILE *f = fopen(path, "rb");
    uint8_t *p;
    long n;

    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return NULL; }
    p = (uint8_t *)malloc((size_t)n + 1);
    if (p && n > 0 && fread(p, 1, (size_t)n, f) != (size_t)n) { free(p); p = NULL; }
    fclose(f);
    if (p) { p[n] = 0; *size = (size_t)n; }
    return p;
}

static int write_file(const char *path, const uint8_t *p, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    if (n && fwrite(p, 1, n, f) != n) { fclose(f); return -1; }
    fclose(f);
    return 0;
}

/* 目录是否存在（同时兼容文件） */
static int dir_exists(const char *path)
{
    PB_STAT_T st;
    if (!path || !path[0]) return 0;
    if (PB_STAT(path, &st) != 0) return 0;
    return PB_ISDIR(st.st_mode);
}

/* 逐级创建目录（相当于 mkdir -p）；返回 0 成功，*created 标记是否真的建过 */
static int ensure_dir(const char *path, int *created)
{
    char   tmp[PBCD_PATH_MAX];
    size_t i, n;

    if (created) *created = 0;
    if (!path || !path[0]) return -1;
    n = strlen(path);
    if (n >= sizeof(tmp)) return -1;

    memcpy(tmp, path, n + 1);
    while (n > 0 && (tmp[n - 1] == '/' || tmp[n - 1] == '\\')) tmp[--n] = 0;
    if (n == 0) return 0;
    if (dir_exists(tmp)) return 0;

    for (i = 1; i <= n; i++) {
        if (tmp[i] == '/' || tmp[i] == '\\' || tmp[i] == 0) {
            char save = tmp[i];
            tmp[i] = 0;
            if (!dir_exists(tmp)) {
                if (PB_MKDIR(tmp) != 0 && !dir_exists(tmp)) {
                    tmp[i] = save;
                    return -1;
                }
                if (created) *created = 1;
            }
            tmp[i] = save;
        }
    }
    return 0;
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static size_t align_up(size_t v, uint32_t a)
{
    if (a < 2) return v;
    return (v + a - 1) / a * a;
}

/* 有界拼接 a+b+c，超长则输出空串（避免 sprintf 越界） */
static void str_cat3(char *dst, size_t cap, const char *a, const char *b, const char *c)
{
    size_t la = strlen(a), lb = strlen(b), lc = strlen(c);
    if (la + lb + lc + 1 > cap) { dst[0] = 0; return; }
    memcpy(dst, a, la);
    memcpy(dst + la, b, lb);
    memcpy(dst + la + lb, c, lc + 1);
}

/* 粗略判断是否"文本"：无 NUL、无异常控制字符；高位字节允许（GBK 汉字） */
static int looks_text(const uint8_t *p, size_t n)
{
    size_t i;
    if (n == 0) return 1;
    for (i = 0; i < n; i++) {
        if (p[i] == 0) return 0;
        if (p[i] < 0x09) return 0;
        if (p[i] > 0x7E && p[i] < 0x80) return 0;
    }
    return 1;
}

/* 整段字节是否为合法 UTF-8 且含非 ASCII（用于提醒"另存为 GBK"） */
static int looks_like_utf8(const uint8_t *p, size_t n)
{
    size_t i = 0;
    int nonascii = 0;

    while (i < n) {
        if (p[i] < 0x80) { i++; continue; }
        nonascii = 1;
        if (p[i] >= 0xC2 && p[i] <= 0xDF && i + 1 < n && (p[i + 1] & 0xC0) == 0x80) { i += 2; continue; }
        if (p[i] >= 0xE0 && p[i] <= 0xEF && i + 2 < n &&
            (p[i + 1] & 0xC0) == 0x80 && (p[i + 2] & 0xC0) == 0x80) { i += 3; continue; }
        if (p[i] >= 0xF0 && p[i] <= 0xF4 && i + 3 < n &&
            (p[i + 1] & 0xC0) == 0x80 && (p[i + 2] & 0xC0) == 0x80 &&
            (p[i + 3] & 0xC0) == 0x80) { i += 4; continue; }
        return 0;
    }
    return nonascii;
}

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
/* UTF-8 -> GBK(936)；仅 Windows 构建可用，失败返回 NULL */
static uint8_t *utf8_to_gbk(const uint8_t *p, size_t n, size_t *out_n)
{
    int wl, gl;
    wchar_t *w;
    char *o;

    wl = MultiByteToWideChar(CP_UTF8, 0, (const char *)p, (int)n, NULL, 0);
    if (wl <= 0) return NULL;
    w = (wchar_t *)malloc((size_t)wl * sizeof(wchar_t));
    if (!w) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, (const char *)p, (int)n, w, wl);

    gl = WideCharToMultiByte(936, 0, w, wl, NULL, 0, NULL, NULL);
    if (gl <= 0) { free(w); return NULL; }
    o = (char *)malloc((size_t)gl);
    if (!o) { free(w); return NULL; }
    WideCharToMultiByte(936, 0, w, wl, o, gl, NULL, NULL);
    free(w);
    *out_n = (size_t)gl;
    return (uint8_t *)o;
}
#endif

/* ===========================================================================
 * 7. PE 结构与资源目录
 *
 *    只做两件事：把资源目录读成一张扁平表；再把整张表连同数据重新铺一遍。
 *    目录块之间是"相对节首的偏移"自引用，所以原地拷贝目录区、只改每条
 *    DATA_ENTRY 里的 RVA/Size 就够了，不必重建三层树。
 * =========================================================================*/
#define PBCD_MAX_RES     4096
#define PBCD_MAX_LEVEL   8
#define PBCD_NAME_MAX    72

typedef struct {
    int      is_str;
    uint32_t id;
    char     str[PBCD_NAME_MAX];
} PBCD_RESNAME;

typedef struct {
    PBCD_RESNAME type;
    PBCD_RESNAME name;
    uint32_t     lang;
    uint32_t     rva;
    uint32_t     size;
    uint32_t     code_page;
    size_t       dir_pos;      /* IMAGE_RESOURCE_DATA_ENTRY 相对 .rsrc 节首 */
    int          is_pbcd;
} PBCD_RES;

typedef struct {
    uint8_t *buf;
    size_t   size;
    uint32_t n_sec, sec_tab, fa, sa;
    int      rs;               /* .rsrc 节下标 */
    uint32_t rsrc_va, rsrc_raw, rsrc_rawsize, rsrc_vsize;
    uint32_t dir_rva, dir_size;
    size_t   size_img_off, checksum_off, size_init_off, dd_off;
    PBCD_RES res[PBCD_MAX_RES];
    int      n_res;
    size_t   dir_area;         /* 目录区（目录块 + 名字串 + DATA_ENTRY）长度 */
} PBCD_PE;

static size_t pe_rva2off(const PBCD_PE *pe, uint32_t rva)
{
    uint32_t i;
    const uint8_t *st = pe->buf + pe->sec_tab;

    for (i = 0; i < pe->n_sec; i++) {
        const uint8_t *s = st + 40 * i;
        uint32_t va = rd32(s + 12), vs = rd32(s + 8);
        uint32_t rs = rd32(s + 16), ro = rd32(s + 20);
        if (rva >= va && rva < va + (vs > rs ? vs : rs))
            return (size_t)ro + (rva - va);
    }
    return (size_t)-1;
}

static int pe_walk(PBCD_PE *pe, uint32_t rel, int level, PBCD_RES *cur)
{
    const uint8_t *sec = pe->buf + pe->rsrc_raw;
    const uint8_t *d;
    uint32_t n, k;

    if (level > PBCD_MAX_LEVEL) return -1;
    if ((size_t)rel + 16 > pe->rsrc_rawsize) return -1;

    d = sec + rel;
    n = (uint32_t)rd16(d + 12) + (uint32_t)rd16(d + 14);   /* named + id */
    if ((size_t)rel + 16 + 8 * (size_t)n > pe->rsrc_rawsize) return -1;
    if ((size_t)rel + 16 + 8 * (size_t)n > pe->dir_area)
        pe->dir_area = (size_t)rel + 16 + 8 * (size_t)n;

    for (k = 0; k < n; k++) {
        uint32_t nm = rd32(d + 16 + 8 * k);
        uint32_t od = rd32(d + 20 + 8 * k);
        PBCD_RESNAME id;

        memset(&id, 0, sizeof(id));
        if (nm & 0x80000000u) {                  /* 名称是字符串 */
            uint32_t so = nm & 0x7FFFFFFFu, ln, j;
            if ((size_t)so + 2 > pe->rsrc_rawsize) return -1;
            ln = rd16(sec + so);
            if ((size_t)so + 2 + 2 * (size_t)ln > pe->rsrc_rawsize) return -1;
            if ((size_t)so + 2 + 2 * (size_t)ln > pe->dir_area)
                pe->dir_area = (size_t)so + 2 + 2 * (size_t)ln;
            id.is_str = 1;
            for (j = 0; j < ln && j < PBCD_NAME_MAX - 1; j++)
                id.str[j] = (char)(sec[so + 2 + 2 * j] & 0x7F);
            id.str[j] = 0;
        } else {                                  /* 名称是序号 */
            id.id = nm;
        }

        if (level == 0)      cur->type = id;
        else if (level == 1) cur->name = id;
        else if (level == 2) cur->lang = id.id;

        if (od & 0x80000000u) {
            if (pe_walk(pe, od & 0x7FFFFFFFu, level + 1, cur) != 0) return -1;
        } else {
            const uint8_t *de = sec + od;
            PBCD_RES *r;

            if ((size_t)od + 16 > pe->rsrc_rawsize) return -1;
            if ((size_t)od + 16 > pe->dir_area) pe->dir_area = (size_t)od + 16;
            if (pe->n_res >= PBCD_MAX_RES) return -1;

            r = &pe->res[pe->n_res++];
            *r = *cur;
            r->rva       = rd32(de);
            r->size      = rd32(de + 4);
            r->code_page = rd32(de + 8);
            r->dir_pos   = od;
        }
    }
    return 0;
}

/* 解析 PE，填好 pe->res[]。返回 0 成功 */
static int pe_open(PBCD_PE *pe, uint8_t *buf, size_t size)
{
    size_t pe_off, opt, st;
    uint16_t magic, n_sec, opt_size;
    uint32_t i, dir_rva, dir_size;
    int found = -1;
    PBCD_RES cur;

    memset(pe, 0, sizeof(*pe));
    pe->buf = buf;
    pe->size = size;
    pe->rs = -1;

    if (size < 0x40 || buf[0] != 'M' || buf[1] != 'Z') return -1;
    pe_off = rd32(buf + 0x3C);
    if (pe_off + 24 > size) return -1;
    if (memcmp(buf + pe_off, "PE\0\0", 4) != 0) return -1;

    n_sec    = rd16(buf + pe_off + 6);
    opt_size = rd16(buf + pe_off + 20);
    opt      = pe_off + 24;
    if (opt + opt_size > size) return -1;

    magic = rd16(buf + opt);
    if (magic == 0x10B) {                    /* PE32 */
        pe->dd_off = opt + 96 + 2 * 8;
    } else if (magic == 0x20B) {             /* PE32+ */
        pe->dd_off = opt + 112 + 2 * 8;
    } else {
        return -1;
    }
    pe->size_init_off = opt + 8;
    pe->size_img_off  = opt + 56;
    pe->checksum_off  = opt + 64;
    pe->sa = rd32(buf + opt + 32);
    pe->fa = rd32(buf + opt + 36);
    pe->n_sec   = n_sec;
    pe->sec_tab = (uint32_t)(opt + opt_size);

    if ((size_t)pe->sec_tab + 40 * (size_t)n_sec > size) return -1;

    dir_rva  = rd32(buf + pe->dd_off);
    dir_size = rd32(buf + pe->dd_off + 4);
    if (!dir_rva || !dir_size) return -1;    /* 没有资源目录 */

    st = pe->sec_tab;
    for (i = 0; i < n_sec; i++) {
        const uint8_t *s = buf + st + 40 * i;
        uint32_t va = rd32(s + 12), vs = rd32(s + 8), rs = rd32(s + 16);
        if (dir_rva >= va && dir_rva < va + (vs > rs ? vs : rs)) { found = (int)i; break; }
    }
    if (found < 0) return -1;

    pe->rs = found;
    {
        const uint8_t *s = buf + st + 40 * (uint32_t)found;
        pe->rsrc_va      = rd32(s + 12);
        pe->rsrc_vsize   = rd32(s + 8);
        pe->rsrc_rawsize = rd32(s + 16);
        pe->rsrc_raw     = rd32(s + 20);
    }
    pe->dir_rva  = dir_rva;
    pe->dir_size = dir_size;

    if ((size_t)pe->rsrc_raw + pe->rsrc_rawsize > size) return -1;

    memset(&cur, 0, sizeof(cur));
    pe->dir_area = 0;
    if (pe_walk(pe, dir_rva - pe->rsrc_va, 0, &cur) != 0) return -1;

    for (i = 0; i < (uint32_t)pe->n_res; i++) {
        PBCD_RES *r = &pe->res[i];
        size_t off = pe_rva2off(pe, r->rva);
        r->is_pbcd = (off != (size_t)-1 && off + 4 <= size &&
                      memcmp(buf + off, PBCD_MAGIC, 4) == 0);
    }
    return 0;
}

/* 类型/名称 → 可显示、可做文件名的文本 */
static void res_name_text(const PBCD_RESNAME *n, char *out, size_t cap)
{
    size_t i, j = 0;

    if (!n->is_str) {
        sprintf(out, "%lu", (unsigned long)n->id);
        return;
    }
    for (i = 0; n->str[i] && j + 1 < cap && j < 40; i++) {
        char c = n->str[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                 (c >= 'a' && c <= 'z') || c == '_' || c == '-';
        out[j++] = ok ? c : '_';
    }
    if (j == 0) out[j++] = '_';
    out[j] = 0;
}

/* 资源 → 文件名主干 res_<type>_<name>_<lang> */
static void res_base(const PBCD_RES *r, char *out, size_t cap)
{
    char t[PBCD_NAME_MAX], n[PBCD_NAME_MAX], l[16];
    res_name_text(&r->type, t, sizeof(t));
    res_name_text(&r->name, n, sizeof(n));
    sprintf(l, "%lu", (unsigned long)r->lang);
    str_cat3(out, cap, "res_", t, "_");
    if (out[0]) {
        size_t used = strlen(out);
        str_cat3(out + used, cap - used, n, "_", l);
    }
    if (!out[0]) out[0] = 0;
}

/* 在输出目录里找 res_base + .txt / .bin / 无扩展名 */
static uint8_t *res_load_edit(const char *dir, const PBCD_RES *r,
                              size_t *len, char *found)
{
    char base[PBCD_NAME_MAX * 2 + 16];
    char path[PBCD_PATH_MAX];
    static const char *exts[3] = { ".txt", ".bin", "" };
    int k;

    res_base(r, base, sizeof(base));
    if (!base[0]) return NULL;

    for (k = 0; k < 3; k++) {
        uint8_t *p;
        str_cat3(path, sizeof(path), dir, "/", base);
        if (!path[0]) return NULL;
        {
            size_t used = strlen(path);
            str_cat3(path + used, sizeof(path) - used, exts[k], "", "");
        }
        if (!path[0]) return NULL;
        p = read_file(path, len);
        if (p) {
            if (found) str_cat3(found, PBCD_NAME_MAX * 2 + 16, base, exts[k], "");
            return p;
        }
    }
    return NULL;
}

/* ===========================================================================
 * 8. 批量提取：-x <exe> <dir> [-a]
 *    默认只取 RCDATA(type=10)：PBCD 块解压成明文；本来就是明文的（汉化版
 *    常见的 1100+ 号资源）原样导出，方便对照。
 * =========================================================================*/
static int cmd_extract(const char *exe_path, const char *dir, int all_types)
{
    size_t size = 0, off;
    uint8_t *data = read_file(exe_path, &size);
    PBCD_PE pe;
    int i, n_ok = 0;
    FILE *idx = NULL;
    char idx_path[PBCD_PATH_MAX];

    if (!data) { fprintf(stderr, "读不到 %s\n", exe_path); return 1; }
    if (pe_open(&pe, data, size) != 0) {
        fprintf(stderr, "%s 不是有效 PE 或没有资源目录\n", exe_path);
        free(data);
        return 1;
    }

    /* 输出目录不存在就建出来（mkdir -p），不让用户对着"导出 0 个资源"猜 */
    {
        int created = 0;
        if (ensure_dir(dir, &created) != 0) {
            fprintf(stderr, "输出目录无法创建: %s\n"
                            "（检查路径是否为空、过长，或有没有写入权限）\n", dir);
            free(data);
            return 1;
        }
        if (created)
            printf("输出目录不存在，已创建: %s\n\n", dir);
    }

    sprintf(idx_path, "%s/index.txt", dir);
    idx = fopen(idx_path, "w");
    if (idx) {
        fprintf(idx, "# PBCD 资源清单（由 pbcd -x 生成）\n");
        fprintf(idx, "# 文件\t类型\t名称\t语言\tRVA\t原始大小\t代码页\t压缩方式\t解压后\n");
    }

    printf("%-24s %-5s %-6s %-6s %10s %10s  %s\n",
           "file", "type", "name", "lang", "orig", "plain", "note");

    for (i = 0; i < pe.n_res; i++) {
        PBCD_RES *r = &pe.res[i];
        char base[PBCD_NAME_MAX * 2 + 16], path[PBCD_PATH_MAX];
        char tn[PBCD_NAME_MAX], nn[PBCD_NAME_MAX];
        uint8_t *out = NULL;
        size_t out_len = 0;
        int is_text;
        const char *ext;

        if (!all_types && (r->type.is_str || r->type.id != 10)) continue;

        off = pe_rva2off(&pe, r->rva);
        if (off == (size_t)-1 || off + r->size > size) continue;

        res_name_text(&r->type, tn, sizeof(tn));
        res_name_text(&r->name, nn, sizeof(nn));

        if (r->is_pbcd) {
            if (pbcd_decompress(data + off, r->size, &out, &out_len) != PBCD_OK) {
                printf("%-24s %-5s %-6s %-6lu  !!! 解压失败，跳过\n",
                       "-", tn, nn, (unsigned long)r->lang);
                continue;
            }
        } else {
            out = data + off;
            out_len = r->size;
        }

        is_text = looks_text(out, out_len);
        if (r->is_pbcd && looks_like_utf8(out, out_len)) {
            printf("%-24s %-5s %-6s %-6lu  !!! 内容是 UTF-8，PowerBASIC 按 ANSI 显示会乱码\n",
                   "-", tn, nn, (unsigned long)r->lang);
        }

        ext = is_text ? ".txt" : ".bin";
        res_base(r, base, sizeof(base));
        str_cat3(path, sizeof(path), dir, "/", base);
        if (path[0]) {
            size_t used2 = strlen(path);
            str_cat3(path + used2, sizeof(path) - used2, ext, "", "");
        }
        if (!path[0]) continue;

        if (write_file(path, out, out_len) != 0) {
            printf("%-24s  !!! 写入失败: %s\n", base, path);
        } else {
            printf("%-24s %-5s %-6s %-6lu %10lu %10lu  %s\n",
                   base, tn, nn, (unsigned long)r->lang,
                   (unsigned long)r->size, (unsigned long)out_len,
                   r->is_pbcd ? "PBCD" : "raw");
            n_ok++;
            if (idx) {
                fprintf(idx, "%s%s\t%s\t%s\t%lu\t0x%08lX\t%lu\t%lu\t%s\t%lu\n",
                        base, ext, tn, nn, (unsigned long)r->lang,
                        (unsigned long)r->rva, (unsigned long)r->size,
                        (unsigned long)r->code_page,
                        r->is_pbcd ? "PBCD" : "raw", (unsigned long)out_len);
            }
        }
        if (r->is_pbcd) free(out);
    }

    if (idx) {
        fclose(idx);
        printf("\n清单: %s\n", idx_path);
    }
    printf("导出 %d 个资源到 %s\n", n_ok, dir);
    free(data);
    return 0;
}

/* ===========================================================================
 * 9. 批量回填：-r <exe> <dir> <out.exe> [-g]
 *
 *    为什么能"原位"重建、不用挪动别的节：
 *      PBEDIT.EXE 里 .rsrc 是最后一个节，且它的 Raw 数据正好结束在文件尾
 *      （0xBB200 + 0xCA600 = 文件长度）。所以新资源节仍然写在 0xBB200，
 *      只需要改节头里的 SizeOfRawData / VirtualSize 和 SizeOfImage，
 *      文件变长或变短都由 .rsrc 自己吸收，其它节的 RVA 一个都不动。
 *
 *    如果目标 EXE 的 .rsrc 不是最后一个节，这里会拒绝执行（避免踩坏别的节）。
 * =========================================================================*/
static uint32_t pe_checksum(const uint8_t *buf, size_t size, size_t csum_off)
{
    uint64_t sum = 0;
    size_t i;

    for (i = 0; i + 1 < size; i += 2) {
        if (i == csum_off || i == csum_off + 2) continue;   /* 跳过校验和字段本身 */
        sum += (uint32_t)buf[i] | ((uint32_t)buf[i + 1] << 8);
        sum = (sum & 0xFFFFFFFFu) + (sum >> 32);
    }
    if (size & 1) {
        sum += buf[size - 1];
        sum = (sum & 0xFFFFFFFFu) + (sum >> 32);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint32_t)(sum + size);
}

static int cmd_rebuild(const char *exe_path, const char *dir, const char *out_path, int to_gbk)
{
    size_t fsize = 0, overlay_off, overlay_len, dir_area, new_len, raw_size;
    size_t out_size, cur, i, total_old = 0, total_new = 0;
    uint8_t *f, *outbuf, *copy = NULL;
    PBCD_PE pe, pe2;
    uint8_t **pay = NULL, **src = NULL;
    size_t *pay_len = NULL, *src_len = NULL;
    int replaced = 0, fail = 0;

#if !defined(_WIN32)
    (void)to_gbk;          /* 非 Windows 构建没有 UTF-8->GBK 转换 */
#endif

    f = read_file(exe_path, &fsize);
    if (!f) { fprintf(stderr, "读不到 %s\n", exe_path); return 1; }
    if (pe_open(&pe, f, fsize) != 0) {
        fprintf(stderr, "%s 不是有效 PE 或没有资源目录\n", exe_path);
        free(f);
        return 1;
    }

    /* .rsrc 必须是最后一个节，否则本工具的重建策略不成立 */
    if ((uint32_t)pe.rs != pe.n_sec - 1) {
        fprintf(stderr, "错误: .rsrc 不是最后一个节，为安全起见不做重建\n");
        free(f);
        return 1;
    }

    if (!dir_exists(dir)) {
        fprintf(stderr, "回填目录不存在: %s\n"
                        "（先用 pbcd -x 解出资源，或确认路径写对了）\n", dir);
        free(f);
        return 1;
    }

    pay      = (uint8_t **)calloc((size_t)pe.n_res, sizeof(uint8_t *));
    src      = (uint8_t **)calloc((size_t)pe.n_res, sizeof(uint8_t *));
    pay_len  = (size_t *)calloc((size_t)pe.n_res, sizeof(size_t));
    src_len  = (size_t *)calloc((size_t)pe.n_res, sizeof(size_t));
    if (!pay || !src || !pay_len || !src_len) { fprintf(stderr, "内存不足\n"); return 1; }

    printf("%-24s %10s %10s  %s\n", "file", "old", "new", "note");

    for (i = 0; i < (size_t)pe.n_res; i++) {
        PBCD_RES *r = &pe.res[i];
        char found[PBCD_NAME_MAX * 2 + 16];
        size_t off = pe_rva2off(&pe, r->rva);
        uint8_t *edit;
        size_t edit_len = 0;

        found[0] = 0;
        edit = res_load_edit(dir, r, &edit_len, found);

        if (!edit) {                       /* 没提供文件：原样保留 */
            if (off == (size_t)-1 || off + r->size > fsize) {
                printf("%-24s  !!! 数据越界，跳过\n", "-");
                continue;
            }
            pay[i] = f + off;
            pay_len[i] = r->size;
            continue;
        }

        if (!r->is_pbcd && looks_like_utf8(edit, edit_len)) {
            printf("     %s: 警告，内容是 UTF-8，PowerBASIC 按 ANSI 显示会乱码\n", found);
        }

        if (r->is_pbcd) {
            uint8_t *conv = NULL;
            size_t conv_len = 0;
            uint8_t *blob = NULL, *chk = NULL;
            size_t blob_len = 0, chk_len = 0;
            pbcd_status st;

            if (looks_like_utf8(edit, edit_len)) {
#if defined(_WIN32)
                if (to_gbk) {
                    conv = utf8_to_gbk(edit, edit_len, &conv_len);
                    if (!conv) {
                        fprintf(stderr, "%s: UTF-8 转 GBK 失败\n", found);
                        free(edit);
                        fail = 1;
                        continue;
                    }
                    printf("     %s: 已按 -g 从 UTF-8 转为 GBK (%lu 字节)\n",
                           found, (unsigned long)conv_len);
                } else
#endif
                {
                    printf("     %s: 警告，内容是 UTF-8，PowerBASIC 按 ANSI 显示会乱码（用 -g 自动转 GBK）\n",
                           found);
                }
            }

            st = pbcd_compress(conv ? conv : edit, conv ? conv_len : edit_len, &blob, &blob_len);
            if (st != PBCD_OK) {
                fprintf(stderr, "%s: 压缩失败 %s\n", found, pbcd_strerror(st));
                free(edit); free(conv); fail = 1; continue;
            }
            st = pbcd_decompress(blob, blob_len, &chk, &chk_len);
            if (st != PBCD_OK || chk_len != (conv ? conv_len : edit_len) ||
                memcmp(chk, conv ? conv : edit, chk_len) != 0) {
                fprintf(stderr, "%s: 压缩后自检失败，已放弃替换\n", found);
                free(edit); free(conv); free(blob); free(chk); fail = 1; continue;
            }
            free(chk);

            src[i] = conv ? conv : edit;
            src_len[i] = conv ? conv_len : edit_len;
            pay[i] = blob;
            pay_len[i] = blob_len;
            total_old += r->size;
            total_new += blob_len;
            printf("%-24s %10lu %10lu  %s\n", found,
                   (unsigned long)r->size, (unsigned long)blob_len,
                   blob_len > r->size ? "变大（需重建）"
                                      : (blob_len == r->size ? "等长" : "变小"));
            replaced++;
        } else {
            src[i] = edit;
            src_len[i] = edit_len;
            pay[i] = edit;
            pay_len[i] = edit_len;
            total_old += r->size;
            total_new += edit_len;
            printf("%-24s %10lu %10lu  raw\n",
                   found, (unsigned long)r->size, (unsigned long)edit_len);
            replaced++;
        }
    }

    if (!replaced) {
        printf("\n目录 %s 里没有找到任何可回填的文件，未生成新 EXE\n", dir);
        printf("文件命名必须是 res_<类型>_<名称>_<语言>.txt（或 .bin），例如：\n"
               "    res_10_102_1033.txt\n");
        printf("先用 pbcd -x 导出一份，在导出的文件上改，最省事。\n");
        free(f);
        return 1;
    }

    /* ---- 铺新节：目录区原样拷贝，数据块依次排在后面 ---- */
    dir_area = align_up(pe.dir_area, 8);
    new_len = dir_area;
    for (i = 0; i < (size_t)pe.n_res; i++) new_len += align_up(pay_len[i], 8);

    raw_size   = align_up(new_len, pe.fa);
    overlay_off = (size_t)pe.rsrc_raw + pe.rsrc_rawsize;
    overlay_len = fsize > overlay_off ? fsize - overlay_off : 0;
    out_size   = (size_t)pe.rsrc_raw + raw_size + overlay_len;

    outbuf = (uint8_t *)calloc(out_size ? out_size : 1, 1);
    if (!outbuf) { fprintf(stderr, "内存不足\n"); free(f); return 1; }

    memcpy(outbuf, f, pe.rsrc_raw);                                   /* 头部 + 前面的节 */
    memcpy(outbuf + pe.rsrc_raw, f + pe.rsrc_raw, dir_area);          /* 目录区原样 */
    if (overlay_len)
        memcpy(outbuf + pe.rsrc_raw + raw_size, f + overlay_off, overlay_len);

    cur = dir_area;
    for (i = 0; i < (size_t)pe.n_res; i++) {
        PBCD_RES *r = &pe.res[i];
        uint8_t *de = outbuf + pe.rsrc_raw + r->dir_pos;

        if (pay[i] == NULL && pay_len[i] == 0) {   /* 原数据越界等异常：置空 */
            wr32(de, 0);
            wr32(de + 4, 0);
            continue;
        }
        wr32(de,     pe.rsrc_va + (uint32_t)cur);
        wr32(de + 4, (uint32_t)pay_len[i]);
        memcpy(outbuf + pe.rsrc_raw + cur, pay[i], pay_len[i]);
        cur += align_up(pay_len[i], 8);
    }

    /* ---- 改头 ---- */
    {
        uint8_t *s = outbuf + pe.sec_tab + 40 * (uint32_t)pe.rs;
        wr32(s + 8,  (uint32_t)new_len);        /* VirtualSize   */
        wr32(s + 16, (uint32_t)raw_size);       /* SizeOfRawData */
    }
    wr32(outbuf + pe.dd_off + 4, (uint32_t)new_len);
    wr32(outbuf + pe.size_img_off,
         (uint32_t)align_up((size_t)pe.rsrc_va + new_len, pe.sa));
    {
        uint32_t si = rd32(outbuf + pe.size_init_off);
        int32_t  delta = (int32_t)raw_size - (int32_t)pe.rsrc_rawsize;
        if ((int64_t)si + delta > 0)
            wr32(outbuf + pe.size_init_off, (uint32_t)((int64_t)si + delta));
    }
    if (rd32(f + pe.checksum_off) != 0)
        wr32(outbuf + pe.checksum_off, pe_checksum(outbuf, out_size, pe.checksum_off));

    /* ---- 自检：重新解析新文件，逐条比对内容 ---- */
    copy = (uint8_t *)malloc(out_size);
    if (copy) memcpy(copy, outbuf, out_size);
    if (copy && pe_open(&pe2, copy, out_size) == 0) {
        size_t j;
        if (pe2.n_res != pe.n_res)
            printf("!! 资源条数变化 %d -> %d\n", pe.n_res, pe2.n_res);
        for (j = 0; j < (size_t)pe2.n_res && j < (size_t)pe.n_res; j++) {
            PBCD_RES *r = &pe2.res[j];
            size_t off = pe_rva2off(&pe2, r->rva);
            if (off == (size_t)-1 || off + r->size > out_size) {
                printf("!! 第 %lu 条越界\n", (unsigned long)j);
                fail = 1;
                continue;
            }
            if (src[j]) {
                if (r->is_pbcd) {
                    uint8_t *d = NULL;
                    size_t dl = 0;
                    if (pbcd_decompress(outbuf + off, r->size, &d, &dl) != PBCD_OK ||
                        dl != src_len[j] || memcmp(d, src[j], dl) != 0) {
                        printf("!! 第 %lu 条回读不一致\n", (unsigned long)j);
                        fail = 1;
                    }
                    free(d);
                } else if (r->size != src_len[j] ||
                           memcmp(outbuf + off, src[j], src_len[j]) != 0) {
                    printf("!! 第 %lu 条回读不一致\n", (unsigned long)j);
                    fail = 1;
                }
            }
        }
    } else {
        printf("!! 新文件无法重新解析\n");
        fail = 1;
    }
    free(copy);

    if (fail) {
        fprintf(stderr, "\n自检未通过，未写出文件\n");
        free(f);
        free(outbuf);
        free(pay); free(src); free(pay_len); free(src_len);
        return 1;
    }

    if (write_file(out_path, outbuf, out_size) != 0) {
        fprintf(stderr, "写不出 %s\n", out_path);
        free(f); free(outbuf);
        free(pay); free(src); free(pay_len); free(src_len);
        return 1;
    }

    printf("\n资源节:     %lu -> %lu 字节（目录区 %lu）\n",
           (unsigned long)pe.rsrc_rawsize, (unsigned long)raw_size,
           (unsigned long)dir_area);
    printf("压缩数据:   %lu -> %lu 字节\n",
           (unsigned long)total_old, (unsigned long)total_new);
    printf("文件大小:   %lu -> %lu 字节 (%+ld)\n",
           (unsigned long)fsize, (unsigned long)out_size,
           (long)out_size - (long)fsize);
    printf("已写出:     %s\n", out_path);

    free(f);
    free(outbuf);
    free(pay); free(src); free(pay_len); free(src_len);
    return 0;
}

/* ===========================================================================
 * 10. 自测与命令行
 * =========================================================================*/
static int selftest(void)
{
    static const char *text =
        "[&File]\n    &New File|IDM.NEWFILE\n"
        "    &Open File...|IDM.OPENFILE\n"
        "Message text, statement separation, IDM.ABOUT=About the PowerBASIC IDE\n";
    int case_no;

    for (case_no = 0; case_no < 6; case_no++) {
        uint8_t *src = NULL, *enc = NULL, *dec = NULL;
        size_t   slen = 0, elen = 0, dlen = 0, i;
        pbcd_status st;

        switch (case_no) {
        case 0: slen = 0; src = (uint8_t *)malloc(1); break;
        case 1: slen = 1; src = (uint8_t *)malloc(1); src[0] = 'A'; break;
        case 2: slen = 2; src = (uint8_t *)malloc(2); src[0] = 'A'; src[1] = 'B'; break;
        case 3:
            slen = 256; src = (uint8_t *)malloc(256);
            for (i = 0; i < 256; i++) src[i] = (uint8_t)i;
            break;
        case 4:
            slen = 100000; src = (uint8_t *)malloc(slen);
            for (i = 0; i < slen; i++) src[i] = (uint8_t)(i * 37 + (i >> 5));
            break;
        default:
            slen = strlen(text); src = (uint8_t *)malloc(slen);
            memcpy(src, text, slen);
            break;
        }

        st = pbcd_compress(src, slen, &enc, &elen);
        if (st != PBCD_OK) { printf("case %d: compress failed: %s\n", case_no, pbcd_strerror(st)); return 1; }

        st = pbcd_decompress(enc, elen, &dec, &dlen);
        if (st != PBCD_OK) { printf("case %d: decompress failed: %s\n", case_no, pbcd_strerror(st)); return 1; }

        if (dlen != slen || (slen && memcmp(src, dec, slen) != 0)) {
            printf("case %d: MISMATCH (%lu -> %lu)\n", case_no,
                   (unsigned long)slen, (unsigned long)dlen);
            return 1;
        }
        printf("case %d: ok   raw=%6lu  pbcd=%6lu\n", case_no,
               (unsigned long)slen, (unsigned long)elen);
        free(src); free(enc); free(dec);
    }
    printf("all self tests passed\n");
    return 0;
}

int main(int argc, char **argv)
{
    const char *mode;
    int all_types = 0, to_gbk = 0, i;

    if (argc < 2) goto usage;
    mode = argv[1];

    if (strcmp(mode, "-t") == 0)
        return selftest();

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-a") == 0) all_types = 1;
        else if (strcmp(argv[i], "-g") == 0) to_gbk = 1;
    }

    if (strcmp(mode, "-d") == 0 && argc >= 4) {
        size_t in_size = 0, out_size = 0;
        uint8_t *in = read_file(argv[2], &in_size);
        uint8_t *out = NULL;
        pbcd_status st;

        if (!in) { fprintf(stderr, "cannot read %s\n", argv[2]); return 1; }
        st = pbcd_decompress(in, in_size, &out, &out_size);
        if (st != PBCD_OK) {
            fprintf(stderr, "decompress failed: %s\n", pbcd_strerror(st));
            free(in);
            return 1;
        }
        if (write_file(argv[3], out, out_size) != 0) { free(in); free(out); return 1; }
        printf("decoded: %lu -> %lu bytes\n",
               (unsigned long)in_size, (unsigned long)out_size);
        free(in); free(out);
        return 0;
    }

    if (strcmp(mode, "-e") == 0 && argc >= 4) {
        size_t in_size = 0, out_size = 0;
        uint8_t *in = read_file(argv[2], &in_size);
        uint8_t *out = NULL;
        pbcd_status st;

        if (!in) { fprintf(stderr, "cannot read %s\n", argv[2]); return 1; }
        st = pbcd_compress(in, in_size, &out, &out_size);
        if (st != PBCD_OK) {
            fprintf(stderr, "compress failed: %s\n", pbcd_strerror(st));
            free(in);
            return 1;
        }
        if (write_file(argv[3], out, out_size) != 0) { free(in); free(out); return 1; }
        printf("encoded: %lu -> %lu bytes\n",
               (unsigned long)in_size, (unsigned long)out_size);
        free(in); free(out);
        return 0;
    }

    if (strcmp(mode, "-x") == 0 && argc >= 4)
        return cmd_extract(argv[2], argv[3], all_types);

    if (strcmp(mode, "-r") == 0 && argc >= 5)
        return cmd_rebuild(argv[2], argv[3], argv[4], to_gbk);

usage:
    fprintf(stderr,
            "PBCD codec / PowerBASIC RC_DATA 汉化工具\n"
            "  %s -d <in.pbcd> <out.bin>          单块解压\n"
            "  %s -e <in.bin>  <out.pbcd>         单块压缩\n"
            "  %s -x <exe> <dir> [-a]             批量提取资源（默认只取 RCDATA，目录自动创建）\n"
            "  %s -r <exe> <dir> <out.exe> [-g]   批量压缩并重写资源节\n"
            "  %s -t                              自测\n"
            "       -a                              提取所有类型（含图标、版本信息等）\n"
            "       -g                              把 UTF-8 文本自动转成 GBK(936)，仅 Windows 构建有效\n",
            argv[0], argv[0], argv[0], argv[0], argv[0]);
    return 1;
}
//（注：内容由AI生成）