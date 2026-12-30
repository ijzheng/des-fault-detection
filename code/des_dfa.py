# Differential Fault Analysis of DES (see ../reports/).
#
# From one correct ciphertext and 32 faulty ciphertexts (single-bit
# fault injected into R15 in the 15th round, listed in chiffre.txt),
# recover the last-round subkey K16, then the full 64-bit DES key K.
#
# Run from this directory:  python3 des_dfa.py
# All output is produced by main() at the bottom of this file.

from collections import Counter

PLAINTEXT = "2319c7614c23c838"          # message clair
CIPHERTEXT = "7669ae88f4184d48"         # message chiffré (correct)
FAULTY_FILE = "chiffre.txt"             # 32 faulty ciphertexts, hex

IPtable = (58, 50, 42, 34, 26, 18, 10, 2,
           60, 52, 44, 36, 28, 20, 12, 4,
           62, 54, 46, 38, 30, 22, 14, 6,
           64, 56, 48, 40, 32, 24, 16, 8,
           57, 49, 41, 33, 25, 17,  9, 1,
           59, 51, 43, 35, 27, 19, 11, 3,
           61, 53, 45, 37, 29, 21, 13, 5,
           63, 55, 47, 39, 31, 23, 15, 7)
#Permitation initiale

P_box =(16, 7,20,21,29,12,28,17,
        1 ,15,23,26, 5,18,31,10,
        2 ,8 ,24,14,32,27, 3, 9,
        19,13,30, 6,22,11, 4,25)
#Permutation box
#32
Pinvtable=(9, 17, 23, 31, 13, 28, 2, 18,
      24, 16, 30, 6, 26, 20, 10, 1,
      8, 14, 25, 3, 4, 29, 11, 19,
      32, 12, 22, 7, 5, 27, 15, 21)


E_box = (32,1,2,3,4,5,
        4,5,6,7,8,9,
        8,9,10,11,12,13,
        12,13,14,15,16,17,
        16,17,18,19,20,21,
        20,21,22,23,24,25,
        24,25,26,27,28,29,
        28,29,30,31,32,1,)
#expansion

sBox = 8*[64*[0]]

sBox[0] = (14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7,
            0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8,
            4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0,
           15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13)

sBox[1] = (15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10,
            3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5,
            0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15,
           13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9)

sBox[2] = (10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8,
           13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1,
           13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7,
            1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12)

sBox[3] = ( 7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15,
           13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9,
           10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4,
            3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14)

sBox[4] = ( 2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9,
           14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6,
            4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14,
           11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3)

sBox[5] = (12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11,
           10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8,
            9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6,
            4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13)

sBox[6] = ( 4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1,
           13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6,
            1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2,
            6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12)

sBox[7] = (13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7,
            1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2,
            7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8,
            2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11)



def convert(character):
    return bin(int(character,16))
#hexa to bin

# list to bin
def ltb(liste):
    chr=""
    for i in liste:
        chr+=str(i)
    return chr

def xor(A,B):
    #A,B deux characters binaires
    return ltb([ord(a) ^ ord(b) for a,b in zip(A,B)])

def regularise(k,n):
    n=n[2:]
    if len(n)<k:
        n="0"*(k-len(n))+n
    return n

def permutation(L,table):
    l="0"+L
    F=""
    for item in table:
        F+=l[item]
    return F
#Inversion

def S_i(L,i): #6 bits to 4 bits
    r=2*int(L[0])+int(L[5])
    c=int(L[1]+L[2]+L[3]+L[4],2)
    n=bin(sBox[i][16*r+c])
    number=regularise(4,n)
    return ltb(number)

def possibility(char):
    RE6=[regularise(6,bin(i)) for i in range(2**6)]
    L=[]
    if len(char)==6:
        for i in RE6:
            for j in RE6:
                if xor(i,j)==char:
                    L.append((i,j))
    return L

PC1table =      (57, 49, 41, 33, 25, 17,  9,
                 1, 58, 50, 42, 34, 26, 18,
                10,  2, 59, 51, 43, 35, 27,
                19, 11,  3, 60, 52, 44, 36,
                63, 55, 47, 39, 31, 23, 15,
                 7, 62, 54, 46, 38, 30, 22,
                14,  6, 61, 53, 45, 37, 29,
                21, 13,  5, 28, 20, 12,  4)

PC2table= (14, 17, 11, 24,  1,  5,  3, 28,
               15,  6, 21, 10, 23, 19, 12,  4,
               26,  8, 16,  7, 27, 20, 13,  2,
               41, 52, 31, 37, 47, 55, 30, 40,
               51, 45, 33, 48, 44, 49, 39, 56,
               34, 53, 46, 42, 50, 36, 29, 32)

PC1_inv=(8,16,24,56,52,44,36,0,
        7,15,23,55,51,43,35,0,
        6,14,22,54,50,42,34,0,
        5,13,21,53,49,41,33,0,
        4,12,20,28,48,40,32,0,
        3,11,19,27,47,39,31,0,
        2,10,18,26,46,38,30,0,
        1,9,17,25,45,37,29,0)

PC2_inv=(5,24,7,16,6,10,20,
        18,0,12,3,15,23,1,
        9,19,2,0,14,22,11,
        0,13,4,0,17,21,8,
        47,31,27,48,35,41,0,
        46,28,0,39,32,25,44,
        0,37,34,43,29,36,38,
        45,33,26,42,0,30,40)

hex_bin_box = {
        '0': '0000', '1': '0001', '2': '0010', '3': '0011',
        '4': '0100', '5': '0101', '6': '0110', '7': '0111',
        '8': '1000', '9': '1001', 'a': '1010', 'b': '1011',
        'c': '1100', 'd': '1101', 'e': '1110', 'f': '1111',
}
hex2bin = lambda hexstr: ''.join(hex_bin_box[i] for i in hexstr)             #用于16进制字符串转二进制字符串
# 矩阵转换lambda表达式
translation = lambda item, box: ''.join(item[i - 1] for i in box)
#置换

#秘钥的PC1矩阵
K64_56 = [
                57, 49, 41, 33, 25, 17, 9,
                1, 58, 50, 42, 34, 26, 18,
                10, 2, 59, 51, 43, 35, 27,
                19, 11, 3, 60, 52, 44, 36,
                63, 55, 47, 39, 31, 23, 15,
                7, 62, 54, 46, 38, 30, 22,
                14, 6, 61, 53, 45, 37, 29,
                21, 13, 5, 28, 20, 12, 4,
        ]

#秘钥的PC2矩阵
K56_48 = [
        14, 17, 11, 24, 1, 5, 3, 28,
        15, 6, 21, 10, 23, 19, 12, 4,
        26, 8, 16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40,
        51, 45, 33, 48, 44, 49, 39, 56,
        34, 53, 46, 42, 50, 36, 29, 32
]

Kleft_shift = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

#获取轮秘钥
def get_Kn(Key):# 生成Ki(共16轮密钥)
        K64 = hex2bin(Key)  #转bit串
        K56 = translation(K64, K64_56)#PC1
        Cn = [K56[:28]]
        Dn = [K56[28:]]#分成两部分，左边和右边分别循环左移
        for i in range(16):
                Cn.append(Cn[-1][Kleft_shift[i]:] + Cn[-1][:Kleft_shift[i]])
        for i in range(16):
                Dn.append(Dn[-1][Kleft_shift[i]:] + Dn[-1][:Kleft_shift[i]])
        Kn = [translation(Cn[i] + Dn[i], K56_48) for i in range(1, 17)]
        #PC2 把左边和右边移动后的拼合在一起（64位）进行pc2得到sous cle（消掉八位），
        return Kn

##处理输入,输入的字符串转ascii(0x)，再分组，每16位0x一组，不足用0补齐
def divide(P):
        l = len(P)
        Pn = []
        while not l % 16 == 0:
                P = P + '0'
                l = len(P)
        else:
                for i in range(0, l, 16):
                        Pn.append(P[i:i + 16])
        return Pn


S_box = [
        [
                0xe, 0x4, 0xd, 0x1, 0x2, 0xf, 0xb, 0x8, 0x3, 0xa, 0x6, 0xc, 0x5, 0x9, 0x0, 0x7,
                0x0, 0xf, 0x7, 0x4, 0xe, 0x2, 0xd, 0x1, 0xa, 0x6, 0xc, 0xb, 0x9, 0x5, 0x3, 0x8,
                0x4, 0x1, 0xe, 0x8, 0xd, 0x6, 0x2, 0xb, 0xf, 0xc, 0x9, 0x7, 0x3, 0xa, 0x5, 0x0,
                0xf, 0xc, 0x8, 0x2, 0x4, 0x9, 0x1, 0x7, 0x5, 0xb, 0x3, 0xe, 0xa, 0x0, 0x6, 0xd,
        ],
        [
                0xf, 0x1, 0x8, 0xe, 0x6, 0xb, 0x3, 0x4, 0x9, 0x7, 0x2, 0xd, 0xc, 0x0, 0x5, 0xa,
                0x3, 0xd, 0x4, 0x7, 0xf, 0x2, 0x8, 0xe, 0xc, 0x0, 0x1, 0xa, 0x6, 0x9, 0xb, 0x5,
                0x0, 0xe, 0x7, 0xb, 0xa, 0x4, 0xd, 0x1, 0x5, 0x8, 0xc, 0x6, 0x9, 0x3, 0x2, 0xf,
                0xd, 0x8, 0xa, 0x1, 0x3, 0xf, 0x4, 0x2, 0xb, 0x6, 0x7, 0xc, 0x0, 0x5, 0xe, 0x9,
        ],
        [
                0xa, 0x0, 0x9, 0xe, 0x6, 0x3, 0xf, 0x5, 0x1, 0xd, 0xc, 0x7, 0xb, 0x4, 0x2, 0x8,
                0xd, 0x7, 0x0, 0x9, 0x3, 0x4, 0x6, 0xa, 0x2, 0x8, 0x5, 0xe, 0xc, 0xb, 0xf, 0x1,
                0xd, 0x6, 0x4, 0x9, 0x8, 0xf, 0x3, 0x0, 0xb, 0x1, 0x2, 0xc, 0x5, 0xa, 0xe, 0x7,
                0x1, 0xa, 0xd, 0x0, 0x6, 0x9, 0x8, 0x7, 0x4, 0xf, 0xe, 0x3, 0xb, 0x5, 0x2, 0xc,
        ],
        [
                0x7, 0xd, 0xe, 0x3, 0x0, 0x6, 0x9, 0xa, 0x1, 0x2, 0x8, 0x5, 0xb, 0xc, 0x4, 0xf,
                0xd, 0x8, 0xb, 0x5, 0x6, 0xf, 0x0, 0x3, 0x4, 0x7, 0x2, 0xc, 0x1, 0xa, 0xe, 0x9,
                0xa, 0x6, 0x9, 0x0, 0xc, 0xb, 0x7, 0xd, 0xf, 0x1, 0x3, 0xe, 0x5, 0x2, 0x8, 0x4,
                0x3, 0xf, 0x0, 0x6, 0xa, 0x1, 0xd, 0x8, 0x9, 0x4, 0x5, 0xb, 0xc, 0x7, 0x2, 0xe,
        ],
        [
                0x2, 0xc, 0x4, 0x1, 0x7, 0xa, 0xb, 0x6, 0x8, 0x5, 0x3, 0xf, 0xd, 0x0, 0xe, 0x9,
                0xe, 0xb, 0x2, 0xc, 0x4, 0x7, 0xd, 0x1, 0x5, 0x0, 0xf, 0xa, 0x3, 0x9, 0x8, 0x6,
                0x4, 0x2, 0x1, 0xb, 0xa, 0xd, 0x7, 0x8, 0xf, 0x9, 0xc, 0x5, 0x6, 0x3, 0x0, 0xe,
                0xb, 0x8, 0xc, 0x7, 0x1, 0xe, 0x2, 0xd, 0x6, 0xf, 0x0, 0x9, 0xa, 0x4, 0x5, 0x3,
        ],
        [
                0xc, 0x1, 0xa, 0xf, 0x9, 0x2, 0x6, 0x8, 0x0, 0xd, 0x3, 0x4, 0xe, 0x7, 0x5, 0xb,
                0xa, 0xf, 0x4, 0x2, 0x7, 0xc, 0x9, 0x5, 0x6, 0x1, 0xd, 0xe, 0x0, 0xb, 0x3, 0x8,
                0x9, 0xe, 0xf, 0x5, 0x2, 0x8, 0xc, 0x3, 0x7, 0x0, 0x4, 0xa, 0x1, 0xd, 0xb, 0x6,
                0x4, 0x3, 0x2, 0xc, 0x9, 0x5, 0xf, 0xa, 0xb, 0xe, 0x1, 0x7, 0x6, 0x0, 0x8, 0xd,
        ],
        [
                0x4, 0xb, 0x2, 0xe, 0xf, 0x0, 0x8, 0xd, 0x3, 0xc, 0x9, 0x7, 0x5, 0xa, 0x6, 0x1,
                0xd, 0x0, 0xb, 0x7, 0x4, 0x9, 0x1, 0xa, 0xe, 0x3, 0x5, 0xc, 0x2, 0xf, 0x8, 0x6,
                0x1, 0x4, 0xb, 0xd, 0xc, 0x3, 0x7, 0xe, 0xa, 0xf, 0x6, 0x8, 0x0, 0x5, 0x9, 0x2,
                0x6, 0xb, 0xd, 0x8, 0x1, 0x4, 0xa, 0x7, 0x9, 0x5, 0x0, 0xf, 0xe, 0x2, 0x3, 0xc,
        ],
        [
                0xd, 0x2, 0x8, 0x4, 0x6, 0xf, 0xb, 0x1, 0xa, 0x9, 0x3, 0xe, 0x5, 0x0, 0xc, 0x7,
                0x1, 0xf, 0xd, 0x8, 0xa, 0x3, 0x7, 0x4, 0xc, 0x5, 0x6, 0xb, 0x0, 0xe, 0x9, 0x2,
                0x7, 0xb, 0x4, 0x1, 0x9, 0xc, 0xe, 0x2, 0x0, 0x6, 0xa, 0xd, 0xf, 0x3, 0x5, 0x8,
                0x2, 0x1, 0xe, 0x7, 0x4, 0xa, 0x8, 0xd, 0xf, 0xc, 0x9, 0x0, 0x3, 0x5, 0x6, 0xb,
        ],
]


#F函数
def F(R,Ki): #R是32bits，Ki是48bits,
        R = translation(R, E_box)      #对R进行E拓展
        R = ''.join('0' if R[i]==Ki[i] else '1' for i in range(48))  #对R和Ki进行异或
        # 确定过S盒的坐标
        ij = [R[i:i+6] for i in range(0,48,6)]     # 按6bit分组
        S_box_loca = [int(ij[n][0]+ij[n][-1],2) * 16 + int(ij[n][1:-1],2) for n in range(8)] # 首尾拼接做行，中间四位做列,这里的行列不用减1，因为4行16列，已经包括0的可能性了
        # print(S_box_loca)
        R = ''.join(hex_bin_box[hex((S_box[n][S_box_loca[n]]))[-1]] for n in range(8))
        # 过P盒
        R = translation(R,P_box)
        return R

def festial(l,r,Ki):
        l_n = r
        #print(l_n)
        r_n = F(l_n,Ki)
        r_n = ''.join('0'if l[i] ==r_n[i] else '1' for i in range(32))

        return l_n,r_n

#IP置换
IP = [
        58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
        57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7
]
#IP逆置换
IP_1=[
        40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,
        38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
        36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,
        34,2,42,10,50,18,58,26,33,1,41, 9,49,17,57,25
]




def DES_enc(P,Key):
        Pn = divide(P)
        result=''
        Kn = get_Kn(Key)
        for p in Pn:
                p = ''.join(hex_bin_box[i] for i in P)      #转为二进制
                p = translation(p, IP)                  #IP置换
                l = p[0:32]
                r = p[32:]
                for i in range(16):
                        l,r = festial(l,r,Kn[i])

                l,r = r,l
                result = result + l+r
        result = translation(result,IP_1)               #IP_1 置换
        return result


# ----------------------------------------------------------------------
# Attack, step 1: recover the last-round subkey K16
# ----------------------------------------------------------------------

def load_faulty_ciphertexts(path=FAULTY_FILE):
    """Read the faulty ciphertexts (hex, spaces ignored) from a file."""
    with open(path) as fichier:
        return [ligne.strip().replace(" ", "") for ligne in fichier if ligne.strip()]


def fault_differences(correct_hex, faulty_hex_list):
    """Return (E(R15), deltas, expanded_faults).

    Applying IP to a ciphertext gives L16 || R16 with R16 = R15, so the
    fault injected into R15 is c = R16' xor R16. For each faulty
    ciphertext we keep Delta = P^-1(L16 xor L16') and E(c).
    """
    l16_r16 = permutation(regularise(64, convert(correct_hex)), IPtable)
    l16, r15 = l16_r16[:32], l16_r16[32:]       # R16 = R15

    deltas, expanded_faults = [], []
    for faulty_hex in faulty_hex_list:
        faulty_bin = regularise(64, convert(faulty_hex))
        l16_faulty, r16_faulty = permutation(faulty_bin, IPtable)[:32], \
            permutation(faulty_bin, IPtable)[32:]
        fault = xor(r16_faulty, r15)            # c, the injected fault
        deltas.append(permutation(xor(l16_faulty, l16), Pinvtable))
        expanded_faults.append(permutation(fault, E_box))

    return permutation(r15, E_box), deltas, expanded_faults


def block_pairs(block, deltas, expanded_faults):
    """(Delta_i, E(c)_i) pairs for one S-box block, keeping Delta_i != 0."""
    pairs = []
    for delta, expanded in zip(deltas, expanded_faults):
        delta_i = delta[block * 4:block * 4 + 4]
        if delta_i != "0000":
            pairs.append((delta_i, expanded[block * 6:block * 6 + 6]))
    return pairs


def candidate_inputs(block, deltas, expanded_faults):
    """All B compatible with every observed pair of this block.

    B must satisfy B xor B' = E(c)_i and S_i(B) xor S_i(B') = Delta_i
    for some B'; the correct B = (E(R15) xor K16)_i is the most
    frequent candidate over the 32 faulty ciphertexts.
    """
    candidates = []
    for delta_i, expanded_i in block_pairs(block, deltas, expanded_faults):
        for b, b_faulty in possibility(expanded_i):
            if xor(S_i(b, block), S_i(b_faulty, block)) == delta_i:
                candidates.append(int(b, 2))
    return candidates


def recover_subkey(correct_hex=CIPHERTEXT, faulty_hex_list=None):
    """Recover K16 (48 bits, hex) from the faulty ciphertexts."""
    if faulty_hex_list is None:
        faulty_hex_list = load_faulty_ciphertexts()
    e_r15, deltas, expanded_faults = fault_differences(correct_hex, faulty_hex_list)

    blocks = []
    for block in range(8):
        candidates = candidate_inputs(block, deltas, expanded_faults)
        best = max(candidates, key=candidates.count)
        blocks.append(regularise(6, bin(best)))

    # Concatenated blocks give E(R15) xor K16; XOR with E(R15) -> K16.
    return hex(int(xor("".join(blocks), e_r15), 2))[2:].zfill(12)


# ----------------------------------------------------------------------
# Attack, step 2: from K16 back to the full key K
# ----------------------------------------------------------------------

def PC2_inverse(K):
    """48 to 56 bits: undo PC2, filling the 8 dropped positions with 0."""
    l = "0" + K
    return "".join(l[item] if item != 0 else "0" for item in PC2_inv)


def replace(K, bit):
    """Replace the 8 unknown positions of a 56-bit string by `bit`."""
    position = [9, 18, 22, 25, 35, 38, 43, 54]
    l1 = list(K)
    for i in range(8):
        l1[position[i] - 1] = bit[i]
    return ltb(l1)


def PC1_inverse(K):
    """56 to 64 bits: undo PC1, parity positions filled with 0 for now."""
    l = "0" + K
    return "".join(l[item] if item != 0 else "0" for item in PC1_inv)


def key_candidates(k16_hex):
    """The 2^8 candidate keys (hex) compatible with the subkey K16.

    The halves of K16 have made a full 28-position rotation in the key
    schedule, so K = PC1^-1(PC2^-1(K16)) up to the 8 bits dropped by PC2.
    """
    k16 = regularise(48, convert(k16_hex))
    k_init = PC2_inverse(k16)                   # 56 bits, 8 zeros to fill
    candidates = []
    for item in (regularise(8, bin(i)) for i in range(2 ** 8)):
        k_possible = replace(k_init, item)
        candidates.append(regularise(16, hex(int(PC1_inverse(k_possible), 2))))
    return candidates


def recover_key(k16_hex, plaintext=PLAINTEXT, ciphertext=CIPHERTEXT):
    """Test the 256 candidates against the known plaintext/ciphertext."""
    for key in key_candidates(k16_hex):
        encrypted = DES_enc(plaintext, key)
        if "".join(hex(int(encrypted[i:i + 4], 2))[-1]
                   for i in range(0, 64, 4)) == ciphertext:
            return key
    return None


def add_parity(key_hex):
    """Restore the odd-parity bit (8th bit) of each byte of the key."""
    bits = regularise(64, convert(key_hex))
    out = ""
    for i in range(8):
        bloc = list(bits[i * 8:i * 8 + 8])
        bloc[7] = "1" if sum(int(x) for x in bloc[:7]) % 2 == 0 else "0"
        out += ltb(bloc)
    return format(int(out, 2), "016x")


# ----------------------------------------------------------------------

def main():
    k16 = recover_subkey()
    key = recover_key(k16)
    print("K16 =", k16)
    print("K (before parity) =", key)
    print("K (with parity)   =", add_parity(key))


if __name__ == "__main__":
    main()
