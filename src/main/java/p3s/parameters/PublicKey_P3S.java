package p3s.parameters;

import p3s.pch.parameters.PublicKey_PCH;
import p3s.sps.PublicKey_SPS;

import java.io.Serializable;

public class PublicKey_P3S implements Serializable {
    PublicKey_PCH pk_pch;
    PublicKey_SPS pk_sign;

    public PublicKey_PCH getPk_pch() {
        return pk_pch;
    }

    public PublicKey_SPS getPk_sign() {
        return pk_sign;
    }

    public PublicKey_P3S(PublicKey_PCH pk_pch, PublicKey_SPS pk_sign) {
        this.pk_pch = pk_pch;
        this.pk_sign = pk_sign;
    }
    public int getLen(){
        int len = pk_pch.getLen()+pk_sign.getLen();
        return len;
    }

}
