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

        # 边缘节点完整密钥（每个节点独立调用 KeyGen）
        Homo.EN = list(range(n_prime))
        Homo.pbk = []
        Homo.pvk = []
        for _ in range(n_prime):
            pbk_i, pvk_i = Homo.PKE_KeyGen()
            Homo.pbk.append(pbk_i)
            Homo.pvk.append(pvk_i)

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

    # ---- FH-HDEM.ProbGen ----
    # 多项式指数的概率编码/盲化，生成服务器验证参数 d*
    # 输入: a_list=[a_1,...,a_K] 系数, alpha_matrix=[[α_{i,j}]] 指数矩阵
    # 输出: (CSER, d_star)
    @staticmethod
    def ProbGen(a_list, alpha_matrix):
        import random
        n = len(alpha_matrix)
        K = len(a_list)
        n_prime = len(Homo.EN)

        if n_prime < Homo.t:
            raise ValueError(f"边缘节点数 {n_prime} 小于门限值 {Homo.t}")

        # 选择 g ← Z_{T_0}^*，T_0 取第一个边缘节点公钥
        T0 = Homo.pbk[0]
        g = number.getRandomInteger(T0.bit_length()) % T0
        while g == 0 or number.GCD(g, T0) != 1:
            g = number.getRandomInteger(T0.bit_length()) % T0

        # 1) 指数盲化与 CRT 分片
        g_matrix = []
        beta_shares = []
        n_list = [Homo.pvk[i][3] for i in range(n_prime)]

        max_prod = 1
        for idx in range(Homo.t):
            max_prod *= n_list[idx]

        for i in range(n):
            g_row = []
            beta_share_row = []
            for j in range(K):
                alpha = alpha_matrix[i][j]
                g_row.append(Homo.fast_exp_mod(g, alpha, T0))

                A = number.getRandomInteger(Homo.lam)
                beta = alpha + A * Homo.p0
                while beta >= max_prod:
                    A = number.getRandomInteger(Homo.lam)
                    beta = alpha + A * Homo.p0

                shares = [beta % Homo.d[idx] for idx in range(n_prime)]
                beta_share_row.append(shares)
            g_matrix.append(g_row)
            beta_shares.append(beta_share_row)

        # 2) 门限子集 ϕ 与 y_{i'} 生成
        phi = sorted(random.sample(range(n_prime), Homo.t))

        D_phi = 1
        for k in phi:
            D_phi *= Homo.d[k]

        max_y = D_phi // n_prime if n_prime > 0 else D_phi
        y_list = []
        for i in phi:
            n_i = n_list[i]
            B = number.getRandomInteger(Homo.lam)
            y_i = n_i + B * Homo.d0
            while y_i >= max_y:
                B = number.getRandomInteger(Homo.lam)
                y_i = n_i + B * Homo.d0
            y_list.append(y_i)

        # 3) 边缘节点解密 + CRT 重构得到 N_ϕ
        y_k_primes = []
        for k in phi:
            y_k = 1
            for idx_i in range(len(phi)):
                y_ik = y_list[idx_i] % Homo.d[k]
                y_k = (y_k * y_ik) % Homo.d[k]

            D_phi_k = D_phi // Homo.d[k]
            D_inv = number.inverse(D_phi_k % Homo.d[k], Homo.d[k])
            y_k_prime = (y_k * D_phi_k * D_inv) % D_phi
            y_k_primes.append(y_k_prime)

        y = sum(y_k_primes) % D_phi
        N_phi = y % Homo.d0

        # 4) 生成编码 g_{i,j,i'} 与 g_ϕ
        g_enc = []
        for idx_i, i in enumerate(phi):
            n_i = n_list[i]
            N_phi_i = N_phi // n_i if n_i != 0 else 0
            if N_phi_i == 0:
                continue
            try:
                N_inv = number.inverse(N_phi_i % n_i, n_i)
            except ValueError:
                continue

            g_ij_list = []
            for ii in range(n):
                for j in range(K):
                    beta_share = beta_shares[ii][j][i]
                    beta_prime = (beta_share * N_inv) % N_phi if N_phi > 0 else 0
                    g_ij_i = Homo.fast_exp_mod(g, beta_prime, T0)
                    g_ij_list.append(g_ij_i)
            g_phi_val = Homo.fast_exp_mod(g, N_phi, T0)
            g_enc.append({'i_prime': i, 'g_ij_list': g_ij_list, 'g_phi': g_phi_val})

        # 5) 计算 G_{i,j} 并验证求 d*
        G_matrix = []
        for i_var in range(n):
            G_row = []
            for j in range(K):
                G = 1
                for enc in g_enc:
                    idx = i_var * K + j
                    if idx < len(enc['g_ij_list']):
                        G = (G * enc['g_ij_list'][idx]) % T0
                G_row.append(G)
            G_matrix.append(G_row)

        d_star = 0
        try:
            g_inv = number.inverse(g, T0)
        except ValueError:
            g_inv = 1

        for d in range(Homo.t):
            g_inv_d = Homo.fast_exp_mod(g_inv, d, T0)
            match = True
            for i_var in range(n):
                for j in range(K):
                    lhs = (G_matrix[i_var][j] * g_inv_d) % T0
                    if lhs != g_matrix[i_var][j]:
                        match = False
                        break
                if not match:
                    break
            if match:
                d_star = d
                break

        CSER = {
            'g_matrix': g_matrix,
            'G_matrix': G_matrix,
            'g_enc': g_enc,
            'N_phi': N_phi,
            'phi': phi,
            'T': T0,
            'g': g
        }
        return CSER, d_star

    # ---- FH-HDEM.SecShare ----
    # 系数加密与秘密共享：对多项式系数、指数、度数进行加密和 CRT 分片
    # 输入: a_list=[a_1,...,a_K], alpha_matrix=[[α_{i,j}]], deg_list=[deg_1,...,deg_K]
    # 输出: 加密分片字典 {C_a, C_N, C_r, C_alpha, C_deg, N_j_list, r_j_list}
    @staticmethod
    def SecShare(a_list, alpha_matrix, deg_list):
        n = len(alpha_matrix)
        K = len(a_list)
        n_prime = len(Homo.EN)
        d_list = Homo.d

        # 1) 加密系数 a_j：为每个 a_j 生成独立密钥 (p_j,q_j,s_j) 并构造 CRT 密文
        C_a = []
        N_j_list = []
        r_j_list = []

        for j in range(K):
            a_j = a_list[j]

            p_j, _ = Homo._generate_safe_prime(Homo.lam)
            q_j, _ = Homo._generate_safe_prime(Homo.lam)
            while q_j == p_j:
                q_j, _ = Homo._generate_safe_prime(Homo.lam)
            s_j, _ = Homo._generate_safe_prime(Homo.lam)
            while s_j == p_j or s_j == q_j:
                s_j, _ = Homo._generate_safe_prime(Homo.lam)

            N_j = p_j * q_j
            T_j = p_j * q_j * s_j

            k_j = number.getRandomInteger(2 * Homo.lam)
            p_0j = number.getRandomInteger(2 * Homo.lam)
            r_j = number.getRandomInteger(Homo.lam)
            r_pj = number.getRandomInteger(Homo.lam)

            a_jq = (a_j + k_j * p_0j) % q_j
            a_jp = (a_j + k_j * p_0j) % p_j

            p_inv = number.inverse(p_j, q_j)
            q_inv = number.inverse(q_j, p_j)

            c_aj = (r_j * (p_inv * p_j * a_jq + q_inv * q_j * a_jp) + r_pj * N_j) % T_j

            C_a.append(c_aj)
            N_j_list.append(N_j)
            r_j_list.append(r_j)

        # 2) 度数编码与 CRT 分片
        #    deg'_j = deg_F - deg_j
        #    deg''_j = deg'_j + A_j * d0
        #    deg_{j,i'} = deg''_j mod d_{i'}
        deg_F = Homo.deg_f
        C_deg = {i: [] for i in range(n_prime)}

        for j in range(K):
            deg_j = deg_list[j]
            deg_prime = deg_F - deg_j
            A = number.getRandomInteger(Homo.lam)
            deg_double_prime = deg_prime + A * Homo.d0
            for i_prime in range(n_prime):
                deg_share = deg_double_prime % d_list[i_prime]
                C_deg[i_prime].append(deg_share)

        # 3) 指数编码与 CRT 分片
        #    α'_{i,j} = α_{i,j} + B_{i,j} * d0
        #    α_{i,j,i'} = α'_{i,j} mod d_{i'}
        C_alpha = {i: [] for i in range(n_prime)}

        for i in range(n):
            for j in range(K):
                alpha = alpha_matrix[i][j]
                B = number.getRandomInteger(Homo.lam)
                alpha_prime = alpha + B * Homo.d0
                for i_prime in range(n_prime):
                    alpha_share = alpha_prime % d_list[i_prime]
                    C_alpha[i_prime].append(alpha_share)

        # 4) 封装 r_j 与 N_j（PKE/TPKE 方案待定，此处返回明文值作为占位）
        C_r = {i: list(r_j_list) for i in range(n_prime)}
        C_N = list(N_j_list)

        return {
            'C_a': C_a,
            'C_N': C_N,
            'C_r': C_r,
            'C_alpha': C_alpha,
            'C_deg': C_deg,
            'N_j_list': N_j_list,
            'r_j_list': r_j_list
        }
