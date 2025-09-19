package p3s.pch.parameters;

import p3s.pch.abe.Parameters.MasterPublicKey_FAME;
import p3s.pch.chet.parameters.PublicKey_CHET;

import java.io.Serializable;

public class PublicKey_PCH implements Serializable {

    private MasterPublicKey_FAME mpk_FAME ;

    private PublicKey_CHET pk_CHET ;

    public PublicKey_PCH(MasterPublicKey_FAME mpk_FAME, PublicKey_CHET pk_CHET) {
        this.mpk_FAME = mpk_FAME;
        this.pk_CHET = pk_CHET;
    }

    public MasterPublicKey_FAME getMpk_FAME() {
        return mpk_FAME;
    }

    public PublicKey_CHET getPk_CHET() {
        return pk_CHET;
    }
    public int getLen(){
        int len = mpk_FAME.getLen()+pk_CHET.getLen();
        return len;
    }
}
