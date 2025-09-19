package mytest.pass;

import basic.EQS.EQSPublicKey;
import basic.EQS.EQSSecretKey;
import mytest.pass.TOABS.TOABSUserPrivateKey;

import java.io.Serializable;


public class PASSSignerPublicSecretKey  implements Serializable {
    private EQSPublicKey pkDW;
    private EQSSecretKey skDW;
    private TOABSUserPrivateKey toabsUserPrivateKey;
    public PASSSignerPublicSecretKey(EQSPublicKey pkDW,EQSSecretKey skDW,TOABSUserPrivateKey toabsUserPrivateKey){
        this.pkDW = pkDW;
        this.skDW = skDW;
        this.toabsUserPrivateKey = toabsUserPrivateKey;
    }
    public EQSPublicKey getPkDW() {
        return pkDW;
    }

    public void setPkDW(EQSPublicKey pkDW) {
        this.pkDW = pkDW;
    }

    public EQSSecretKey getSkDW() {
        return skDW;
    }

    public void setSkDW(EQSSecretKey skDW) {
        this.skDW = skDW;
    }

    public TOABSUserPrivateKey getToabsUserPrivateKey() {
        return toabsUserPrivateKey;
    }

    public void setToabsUserPrivateKey(TOABSUserPrivateKey toabsUserPrivateKey) {
        this.toabsUserPrivateKey = toabsUserPrivateKey;
    }
}
