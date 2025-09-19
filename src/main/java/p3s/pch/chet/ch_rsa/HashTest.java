package p3s.pch.chet.ch_rsa;

import org.junit.Test;
import p3s.pch.chet.ch_rsa.Parameters.KeyPair_CH_RSA;
import p3s.pch.chet.ch_rsa.Parameters.PublicKey_CH_RSA;
import p3s.pch.chet.ch_rsa.generator.CH_RSAHasher;

import java.math.BigInteger;

public class HashTest {
    @Test
    public void test(){
        byte[] message1 = "this is message12323 ".getBytes() ;
        byte[] message2 = "this is message22323 " .getBytes();
        CH_RSAHasher ch_rsaHasher = new CH_RSAHasher();
        ch_rsaHasher.genPublicParameter(2048);
        KeyPair_CH_RSA keyPair_ch_rsa = ch_rsaHasher.genKeyPair();
        PublicKey_CH_RSA pk_ch_rsa = keyPair_ch_rsa.getPk_ch_rsa();
        BigInteger N = keyPair_ch_rsa.getPk_ch_rsa().getN();

        BigInteger[] hashResult = ch_rsaHasher.computeHash(pk_ch_rsa,message1);
        boolean verify1 = ch_rsaHasher.verify( pk_ch_rsa,message1, hashResult);
        boolean verify2 = ch_rsaHasher.verify(pk_ch_rsa, message2, hashResult);
        BigInteger r_p = ch_rsaHasher.adapt(pk_ch_rsa,keyPair_ch_rsa.getSk_ch_rsa(),message1,message2,hashResult);
        BigInteger[] hashResult2= new BigInteger[]{hashResult[0],r_p} ;
        boolean verify3= ch_rsaHasher.verify( pk_ch_rsa,message2, hashResult2);

        System.out.println("verify1:"+verify1);
        System.out.println("verify2:"+verify2);
        System.out.println("verify3:"+verify3);
    }
}
