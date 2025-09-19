package p3s.pch;

import p3s.Params;
import p3s.pch.abe.Parameters.CipherText_FAME;
import p3s.pch.abe.Parameters.MasterKeyPair_FAME;
import p3s.pch.abe.Parameters.SecretKey_FAME;
import p3s.pch.abe.generators.FAME;
import p3s.pch.chet.generators.CHETHasher;
import p3s.pch.chet.parameters.HashResult_CHET;
import p3s.pch.chet.parameters.KeyPair_CHET;
import p3s.pch.chet.parameters.SecretKey_CHET;
import p3s.pch.parameters.*;

import java.math.BigInteger;


public class PCHHasher {
    CHETHasher chetHasher ;
    FAME fame ;
    Params params ;
    public void genPublicParameter(Params params){
        this.params=params;
        chetHasher =  new CHETHasher();
        fame =new FAME(params);
        chetHasher.genPublicParameter(params.SecurityParameter_K);
    }
    public KeyPair_PCH genMasterKey(){
        KeyPair_CHET keyPair_chet = chetHasher.genKeyPair();
        MasterKeyPair_FAME mk_fame = fame.setup();
        PublicKey_PCH publicKey_pch = new PublicKey_PCH(mk_fame.getMpk_FAME(), keyPair_chet.getPk_chet());
        SecretKey_PCH secretKey_pch = new SecretKey_PCH(mk_fame.getMsk_FAME(), keyPair_chet.getSk_chet());
        return new KeyPair_PCH(publicKey_pch,secretKey_pch);
    }

    public SecretKey_CHET_FAME genKey(SecretKey_PCH sk_pch, String[] attributes){
        SecretKey_FAME ssk = fame.genkey(sk_pch.getMsk_FAME(), attributes);
        return new SecretKey_CHET_FAME(sk_pch.getSk_CHET(),ssk) ;
    }

    public HashResult_PCH computeHash (PublicKey_PCH pk_pch, byte[] message, String policy_str){
        HashResult_CHET hashResult_chet = chetHasher.computeHash(message);
        //用FAME将etd加密
        CipherText_FAME cipherText_fame = fame.encrypt(policy_str, hashResult_chet.getEtd().toByteArray());
        return new HashResult_PCH(hashResult_chet,cipherText_fame);
    }

    public boolean verify(PublicKey_PCH pk_pch, byte[] message, HashResult_PCH hashResult_pch){
        HashResult_CHET hashResult_chet = hashResult_pch.getHashResult_chet();
        return chetHasher.verify(message, hashResult_chet);
    }
    public BigInteger[]  adapt(PublicKey_PCH pk_pch, SecretKey_CHET_FAME sk_chet_fame, HashResult_PCH hashResult_pch, byte[] message, byte[] mChg){
        boolean verify = verify(pk_pch, message, hashResult_pch);
        if (!verify){
            System.err.println("hash not correct.");
            System.exit(2);
        }
        byte[] etd_byte = fame.decrypt(sk_chet_fame.getSk_S_FAME(), hashResult_pch.getCipherText_fame());
        SecretKey_CHET etd = new SecretKey_CHET(new BigInteger(etd_byte));
        BigInteger[] r = chetHasher.adapt(sk_chet_fame.getSk_CHET(),etd,  message, mChg, hashResult_pch.getHashResult_chet());
        return r;
    }
}
