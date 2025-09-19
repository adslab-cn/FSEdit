package mytest.pass;

import basic.EQS.EQSPublicParam;
import mytest.pass.TOABS.TOABSPublicKey;
import mytest.pun31.Pun31MasterPublicKey;


public class PASSMasterPublicKey extends Pun31MasterPublicKey {
    private Integer l;
    private EQSPublicParam eqsPublicParam;
    private TOABSPublicKey toabsPublicKey;
    private Pun31MasterPublicKey pun31MasterPublicKey;

    public Integer getL() {
        return l;
    }

    public void setL(Integer l) {
        this.l = l;
    }

    public EQSPublicParam getEqsPublicParam() {
        return eqsPublicParam;
    }

    public void setEqsPublicParam(EQSPublicParam eqsPublicParam) {
        this.eqsPublicParam = eqsPublicParam;
    }

    public TOABSPublicKey getToabsPublicKey() {
        return toabsPublicKey;
    }

    public void setToabsPublicKey(TOABSPublicKey toabsPublicKey) {
        this.toabsPublicKey = toabsPublicKey;
    }

    public Pun31MasterPublicKey getPun31MasterPublicKey() {
        return pun31MasterPublicKey;
    }

    public void setPun31MasterPublicKey(Pun31MasterPublicKey pun31MasterPublicKey) {
        this.pun31MasterPublicKey = pun31MasterPublicKey;
    }
}
