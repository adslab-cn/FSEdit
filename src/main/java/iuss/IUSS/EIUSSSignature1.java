package iuss.IUSS;

import iuss.vrs.EVeRSignature;

import java.io.Serializable;


public class EIUSSSignature1 implements Serializable {
    private EIUSSSignature eiussSignature;//方案1签名
    private EVeRSignature eVeRSignature;// vrs签名
    public EIUSSSignature1(EIUSSSignature eiussSignature,EVeRSignature eVeRSignature){
        this.eiussSignature = eiussSignature;
        this.eVeRSignature = eVeRSignature;
    }
    public EIUSSSignature getEiussSignature() {
        return eiussSignature;
    }

    public void setEiussSignature(EIUSSSignature eiussSignature) {
        this.eiussSignature = eiussSignature;
    }

    public EVeRSignature getEVeRSignature() {
        return eVeRSignature;
    }

    public void setEVeRSignature(EVeRSignature eVeRSignature) {
        this.eVeRSignature = eVeRSignature;
    }
}
