package p3s.pch.chet;

import org.junit.Test;
import p3s.pch.chet.generators.CHETHasher;
import p3s.pch.chet.parameters.HashResult_CHET;
import p3s.pch.chet.parameters.KeyPair_CHET;
import p3s.pch.chet.parameters.PublicKey_CHET;
import p3s.pch.chet.parameters.SecretKey_CHET;

import java.math.BigInteger;

public class HashTest_CHET {
    @Test
    public void test(){
        byte[] message1 ="this is message 1 aaaa " .getBytes();
        byte[] message2 ="this is message 1 nnnn ".getBytes() ;
        CHETHasher chetHasher = new CHETHasher();
        chetHasher.genPublicParameter(2048);
        KeyPair_CHET keyPair_chet = chetHasher.genKeyPair();
        PublicKey_CHET pk_chet = keyPair_chet.getPk_chet();
        SecretKey_CHET sk_chet = keyPair_chet.getSk_chet();
        HashResult_CHET hashResult_chet = chetHasher.computeHash(message1);
        boolean verify1 = chetHasher.verify(message1, hashResult_chet);
        boolean verify2 = chetHasher.verify(message2, hashResult_chet);
        BigInteger[] adapt = chetHasher.adapt(sk_chet,hashResult_chet.getEtd(),message1,message2,hashResult_chet);

        HashResult_CHET hashResult_chet2 = new HashResult_CHET(hashResult_chet.getH1(), hashResult_chet.getH2(), adapt[0], adapt[1],hashResult_chet.getPk1(),hashResult_chet.getPk2(),hashResult_chet.getEtd());
        boolean verify3 = chetHasher.verify(message2, hashResult_chet2);

        System.out.println("verify1:"+verify1);
        System.out.println("verify2:"+verify2);

        System.out.println("verify3:"+verify3);
    }

}
