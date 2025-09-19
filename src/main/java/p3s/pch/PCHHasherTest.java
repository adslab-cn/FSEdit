package p3s.pch;

import p3s.Params;
import p3s.pch.chet.parameters.HashResult_CHET;
import p3s.pch.parameters.HashResult_PCH;
import p3s.pch.parameters.KeyPair_PCH;
import p3s.pch.parameters.SecretKey_CHET_FAME;

import java.math.BigInteger;

public class PCHHasherTest {

    public static void main(String[] args){
        Params params = new Params("a.properties");
        String[] attrs = {"aaaa","bbbb","cccc"} ;
        byte[] mes1 ="this is test message 11111" .getBytes();
        byte[] mesChg ="this is test message 22222".getBytes() ;
        String policy="aaaa and cccc";
        PCHHasher pchHasher = new PCHHasher();
        pchHasher.genPublicParameter(params);
        KeyPair_PCH keyPair_pch =pchHasher.genMasterKey();
        SecretKey_CHET_FAME secretKey_chet_fame = pchHasher.genKey(keyPair_pch.getSk_PCH(),attrs);
        HashResult_PCH hashResult_pch = pchHasher.computeHash(keyPair_pch.getPk_PCH(), mes1, policy);
        boolean verify1 = pchHasher.verify(keyPair_pch.getPk_PCH(), mes1, hashResult_pch);
        boolean verify2 = pchHasher.verify(keyPair_pch.getPk_PCH(), mesChg, hashResult_pch);
        BigInteger[] r = pchHasher.adapt(keyPair_pch.getPk_PCH(), secretKey_chet_fame, hashResult_pch, mes1, mesChg);
        HashResult_CHET hashResult_chet = hashResult_pch.getHashResult_chet();
        HashResult_CHET hashResult_chet2 = new HashResult_CHET(hashResult_chet.getH1(), hashResult_chet.getH2(), r[0], r[1], hashResult_chet.getPk1(), hashResult_chet.getPk2());
        HashResult_PCH hashResult_pch2 = new HashResult_PCH(hashResult_chet2, hashResult_pch.getCipherText_fame());
        System.out.println("verify1:"+verify1);
        System.out.println("verify2:"+verify2);
        boolean verify3 = pchHasher.verify(keyPair_pch.getPk_PCH(), mesChg, hashResult_pch2);

        System.out.println("verify3:"+verify3);
    }

}
