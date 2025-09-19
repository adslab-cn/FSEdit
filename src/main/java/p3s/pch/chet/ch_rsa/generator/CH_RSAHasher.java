package p3s.pch.chet.ch_rsa.generator;

import p3s.pch.chet.ch_rsa.Parameters.KeyPair_CH_RSA;
import p3s.pch.chet.ch_rsa.Parameters.PublicKey_CH_RSA;
import p3s.pch.chet.ch_rsa.Parameters.PublicParameters_CH;
import p3s.pch.chet.ch_rsa.Parameters.SecretKey_CH_RSA;

import java.math.BigInteger;
import java.security.*;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

public class CH_RSAHasher {
    private PublicParameters_CH pp_ch = null;

    public PublicParameters_CH getPp_ch() {
        return pp_ch;
    }

    public void genPublicParameter(int SecurityParameter_K) {
        pp_ch = new PublicParameters_CH();
        pp_ch.setK(SecurityParameter_K);
    }

    public KeyPair_CH_RSA genKeyPair() {
        KeyPairGenerator keyPairGenerator = null;
        try {
            keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
        keyPairGenerator.initialize(pp_ch.getK(), new SecureRandom());
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        RSAPublicKey aPublic = (RSAPublicKey) keyPair.getPublic();
        RSAPrivateKey aPrivate = (RSAPrivateKey) keyPair.getPrivate();
        BigInteger d = aPrivate.getPrivateExponent();
        BigInteger N = aPublic.getModulus();
        BigInteger e = aPublic.getPublicExponent();
        pp_ch.setE(e);
        //选择Hash方法 H
        String H = "SHA-256";
        return new KeyPair_CH_RSA(new PublicKey_CH_RSA(N, H), new SecretKey_CH_RSA(d));
    }

    public BigInteger[] computeHash(PublicKey_CH_RSA pk, byte[] message) {
        String H = pk.getH();
        BigInteger N = pk.getN();
        BigInteger h_m = preHash(message, H, N);// 计算H(M)
        BigInteger e = pp_ch.getE();
        BigInteger r = randomBigInteger(N);//随机生成r
        //计算h=H(M)*r^e
        BigInteger h = h_m.multiply(r.modPow(e, N)).mod(N);
        return new BigInteger[]{h, r};
    }

    public boolean verify(PublicKey_CH_RSA pk, byte[] m, BigInteger[] hashResult) {
        String H = pk.getH();
        BigInteger N = pk.getN();
        BigInteger h_m = preHash(m, H, N);// 计算H(M)
        BigInteger e = pp_ch.getE();
        BigInteger r = hashResult[1];
        BigInteger h = hashResult[0];
        BigInteger h_p = h_m.multiply(r.modPow(e, N)).mod(N);
        return h_p.equals(h);
    }

    public BigInteger adapt(PublicKey_CH_RSA pk, SecretKey_CH_RSA sk_ch_rsa, byte[] m, byte[] mChg, BigInteger[] hashResult) {
        String H = pk.getH();
        BigInteger N = pk.getN();
        BigInteger e = pp_ch.getE();
        BigInteger d = sk_ch_rsa;
        BigInteger r = hashResult[1];
        BigInteger x = preHash(m, H, N);
        BigInteger x_p = preHash(mChg, H, N);
        BigInteger y = x.multiply(r.modPow(e, N)).mod(N);
        BigInteger r_p = y.multiply(x_p.modInverse(N)).modPow(d, N).mod(N);//计算r'=(y(x'^-1))^d
        return r_p;
    }

    private BigInteger preHash(byte[] message, String algorithm, BigInteger n) {
        MessageDigest md = null;
        try {
            md = MessageDigest.getInstance(algorithm);
            md.update(message);
            byte byteBuffer[] = md.digest();
            //将byte转换成BigInteger
            if (n.bitLength() >= byteBuffer.length * 8) {
                return new BigInteger(1, byteBuffer);
            } else {
                byte[] trunc = new byte[n.bitLength() / 8];
                System.arraycopy(byteBuffer, 0, trunc, 0, trunc.length);
                return new BigInteger(1, trunc);
            }

        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    //随机生成小于N的BigInteger
    private BigInteger randomBigInteger(BigInteger n) {
        SecureRandom rand = new SecureRandom();
        BigInteger result = new BigInteger(n.bitLength(), rand);
        while (result.compareTo(n) >= 0) {
            result = new BigInteger(n.bitLength(), rand);
        }
        return result;
    }
}
