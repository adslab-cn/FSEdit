package mytest.pass;

import mytest.pass.TOABS.TOABSUserPrivateKey;
import mytest.pun31.Pun31UserPrivateKey;

import java.io.Serializable;


public class PASSSanitizerPublicSecretKey implements Serializable {
    //PCP-ABE
    private Pun31UserPrivateKey pun31UserPrivateKey;
    //TOABS
    private TOABSUserPrivateKey toabsUserPrivateKey;

    public PASSSanitizerPublicSecretKey(Pun31UserPrivateKey pun31UserPrivateKey,TOABSUserPrivateKey toabsUserPrivateKey){
        this.pun31UserPrivateKey = pun31UserPrivateKey;
        this.toabsUserPrivateKey  =toabsUserPrivateKey;
    }

    public Pun31UserPrivateKey getPun31UserPrivateKey() {
        return pun31UserPrivateKey;
    }

    public void setPun31UserPrivateKey(Pun31UserPrivateKey pun31UserPrivateKey) {
        this.pun31UserPrivateKey = pun31UserPrivateKey;
    }

    public TOABSUserPrivateKey getToabsUserPrivateKey() {
        return toabsUserPrivateKey;
    }

    public void setToabsUserPrivateKey(TOABSUserPrivateKey toabsUserPrivateKey) {
        this.toabsUserPrivateKey = toabsUserPrivateKey;
    }
}
