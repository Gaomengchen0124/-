from Crypto.Util import number


class Homo:
    # ---- 系统参数 (由 PKE_Setup 初始化) ----
    lam = 128          # 安全参数 1^λ
    p0 = None          # 随机素数，|p0| = λ，消息空间 Z_p0
    EN = []            # 边缘节点列表
    pbk = []           # 边缘节点公钥列表
    pvk = []           # 边缘节点私钥列表
    pbk_TPKE = None    # TPKE 公共公钥
    pvk_TPKE = []      # TPKE 私钥碎片列表
    pbk_R = None       # 接收方公钥
    pvk_R = None       # 接收方私钥
    pbk_ser = None     # 云服务器公钥
    pvk_ser = None     # 云服务器私钥
    Z_p0 = None        # 消息空间
    t = 3              # 门限值
    deg_f = 2          # 函数的度数
    deg_j = [2, 2]     # 每个乘积项的度数列表
    d0 = None          # 大素数，|d0| = 3tλ
    d = []             # 大素数列表 d_i'

    # ---- PKE / TPKE 方案实例 (由 PKE_Setup 初始化) ----
    PKE = None         # CPA 安全 PKE 方案实例
    TPKE = None        # 门限 PKE 方案实例

    # 内部方法，快速模幂
    @staticmethod
    def fast_exp_mod(b, e, N):
        result = 1
        while e != 0:
            if (e & 1) == 1:
                result = (result * b) % N
            e >>= 1
            b = (b * b) % N
        return result

    # 内部方法，生成安全素数 p = 2*p' + 1 (p' 也是素数)
    @staticmethod
    def _generate_safe_prime(bits):
        for _ in range(10000):
            p_prime = number.getPrime(bits - 1)
            p = 2 * p_prime + 1
            if number.isPrime(p) and p.bit_length() == bits:
                return p, p_prime
        raise RuntimeError(f"无法生成 {bits} 位安全素数")

    # ---- FH-HDEM.Setup(1^λ) ----
    # 初始化系统级参数：p0, d0, d_i', 各参与方密钥, PKE/TPKE 实例
    @staticmethod
    def PKE_Setup():
        Homo.lam = 128

        # 消息空间素数 p0, |p0| = λ
        Homo.p0 = number.getPrime(Homo.lam)
        while Homo.p0.bit_length() != Homo.lam:
            Homo.p0 = number.getPrime(Homo.lam)
        Homo.Z_p0 = Homo.p0

        # 门限值与函数度数（示例值）
        Homo.t = 3
        Homo.deg_f = 2
        Homo.deg_j = [2, 2]

        # d0, |d0| = 3 * t * lam
        d0_bits = 3 * Homo.t * Homo.lam
        Homo.d0 = number.getPrime(d0_bits)

        # n' 个大素数 d_i' 满足:
        #   d0 < d1 < d2 < ... < d_n'
        #   Π(i=1..t) d_i > d0 * Π(i=n'-t+2..n') d_i
        n_prime = 5
        Homo.d = []
        base_bits = Homo.d0.bit_length() + 1
        for i in range(n_prime):
            di = number.getPrime(base_bits + i * Homo.lam)
            Homo.d.append(di)

        Homo.d.sort()
        prod_t = 1
        for i in range(Homo.t):
            prod_t *= Homo.d[i]
        prod_tm1 = 1
        for i in range(Homo.t - 1):
            prod_tm1 *= Homo.d[-(i + 1)]

        if prod_t <= Homo.d0 * prod_tm1:
            for i in range(Homo.t - 1):
                idx = n_prime - 1 - i
                Homo.d[idx] = number.getPrime(
                    base_bits + idx * Homo.lam + Homo.lam * (Homo.t + 1))
            Homo.d.sort()

        # 边缘节点基本密钥
        Homo.EN = list(range(n_prime))
        Homo.pbk = [number.getPrime(Homo.lam * 2) for _ in range(n_prime)]
        Homo.pvk = [number.getPrime(Homo.lam) for _ in range(n_prime)]

        # 接收方密钥
        Homo.pbk_R = number.getPrime(Homo.lam * 2)
        Homo.pvk_R = number.getPrime(Homo.lam)

        # 云服务器密钥
        Homo.pbk_ser = number.getPrime(Homo.lam * 2)
        Homo.pvk_ser = number.getPrime(Homo.lam)

        # PKE / TPKE 方案实例（具体方案待后续确定，此处占位）
        Homo.PKE = None
        Homo.TPKE = None

    # ---- FH-HDEM.KeyGen(PPAR) ----
    # 为用户 SEN_i 生成计算用公私钥
    # 返回: pbk_i = T_i, pvk_i = (p_i, q_i, s_i, N_i)
    @staticmethod
    def PKE_KeyGen():
        p_i, _ = Homo._generate_safe_prime(Homo.lam)

        q_i, _ = Homo._generate_safe_prime(Homo.lam)
        while q_i == p_i:
            q_i, _ = Homo._generate_safe_prime(Homo.lam)

        s_i, _ = Homo._generate_safe_prime(Homo.lam)
        while s_i == p_i or s_i == q_i:
            s_i, _ = Homo._generate_safe_prime(Homo.lam)

        N_i = p_i * q_i
        T_i = p_i * q_i * s_i

        pbk_i = T_i
        pvk_i = (p_i, q_i, s_i, N_i)
        return pbk_i, pvk_i

    # ---- FH-HDEM.Enc(PPAR, pbk_i, pvk_i, mi, pbk_R) ----
    # 用户端加密
    # 输入: pbk_i=T_i, pvk_i=(p_i,q_i,s_i,N_i), ms=[m1,...,mn] 明文列表, ts 验证数据
    # 输出: (cs, C_Ni, C_ri)
    #   cs   = [C1,...,Cn]  密文数组
    #   C_Ni = PKE.Enc(pbk_ser, Ni)    服务器解密用
    #   C_ri = TPKE.Enc(pbk_TPKE, ri)  边缘节点解密用
    @staticmethod
    def enc(pbk_i, pvk_i, ms, ts):
        Ti = pbk_i
        pi = pvk_i[0]
        qi = pvk_i[1]
        Ni = pvk_i[3]

        # CRT 系数
        pi_inv = number.inverse(pi, qi)
        qi_inv = number.inverse(qi, pi)

        # 随机噪声基数
        p_0i = number.getRandomInteger(2 * Homo.lam)
        while p_0i == 0:
            p_0i = number.getRandomInteger(2 * Homo.lam)

        r_i = number.getRandomInteger(Homo.lam)
        while r_i == 0:
            r_i = number.getRandomInteger(Homo.lam)

        # 比对 ms 与 ts，标记差异后拼接
        ms = list(ms)
        ts = list(ts)
        for i in range(len(ms)):
            if ms[i] != ts[i]:
                ms[i] = 1
                ts[i] = 0
        ms = ms + ts

        # 加密每条明文
        cs = []  
        for m in ms:
            r_ii = number.getRandomInteger(Homo.lam)
            k_ii = number.getRandomInteger(2 * Homo.lam)

            m_q = (m + k_ii * p_0i) % qi
            m_p = (m + k_ii * p_0i) % pi

            c = (r_i * (pi_inv * pi * m_q + qi_inv * qi * m_p) + r_ii * Ni) % Ti
            cs.append(c)

        # 封装 Ni 和 r_i（具体 PKE/TPKE 方案待定，此处返回明文值作为占位）
        C_Ni = Ni
        C_ri = r_i

        return cs, C_Ni, C_ri
