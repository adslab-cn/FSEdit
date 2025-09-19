package p3s.pch.abe;

import org.junit.Test;
import p3s.Params;
import p3s.pch.abe.Parameters.CipherText_FAME;
import p3s.pch.abe.Parameters.MasterKeyPair_FAME;
import p3s.pch.abe.Parameters.SecretKey_FAME;
import p3s.pch.abe.generators.FAME;

public class testFAME {
    @Test
    public void test(){
        Params params = new Params("a.properties");
        FAME fame = new FAME(params);
        MasterKeyPair_FAME msk= fame.setup();

        String[] attrs = {"aaaa","bbbb","cccc","d","e","f","g","h","i","j","k","l","m","n"} ;
        String mes ="this is test message" ;
        SecretKey_FAME secretKey_fame = fame.genkey(msk.getMsk_FAME(), attrs);
        CipherText_FAME ct = fame.encrypt("aaaa and bbbb and cccc and e and f and g and h", mes.getBytes());
        byte[] decrypt = fame.decrypt(secretKey_fame, ct);
        String result = new String(decrypt);

        System.out.println(result);
    }
}
