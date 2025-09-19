package iuss.IUSS;

import basic.EQS.EQSPublicKey;
import basic.EQS.EQSPublicSecretKey;
import basic.EQS.EQSSecretKey;
import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;
import java.util.List;
import java.util.Map;

/**
 * 签名者公私钥
 */

public class EIUSSSignerKey implements Serializable {
    transient private EQSPublicKey eqsPublicKey;//eqs公私钥
    private EQSSecretKey eqsSecretKey;
    private transient List<Element> vrsKey;//vrs公私钥
    byte[][] vrsKeyByte;

    public EQSPublicKey getEqsPublicKey() {
        return eqsPublicKey;
    }

    public void setEqsPublicKey(EQSPublicKey eqsPublicKey) {
        this.eqsPublicKey = eqsPublicKey;
    }

    public EQSSecretKey getEqsSecretKey() {
        return eqsSecretKey;
    }

    public void setEqsSecretKey(EQSSecretKey eqsSecretKey) {
        this.eqsSecretKey = eqsSecretKey;
    }

    public List<Element> getVrsKey() {
        return vrsKey;
    }

    public void setVrsKey(List<Element> vrsKey) {
        this.vrsKey = vrsKey;
    }

    public byte[][] getVrsKeyByte() {
        return vrsKeyByte;
    }

    public void setVrsKeyByte(byte[][] vrsKeyByte) {
        this.vrsKeyByte = vrsKeyByte;
    }

    public EIUSSSignerKey(EQSPublicSecretKey eqsPublicSecretKey){//方案1
        this.eqsPublicKey = eqsPublicSecretKey.getEqsPublicKey();
        this.eqsSecretKey = eqsPublicSecretKey.getEqsSecretKey();
    }
    public EIUSSSignerKey(EQSPublicSecretKey eqsPublicSecretKey,List<Element> vrsKey){//方案2
        this.eqsPublicKey = eqsPublicSecretKey.getEqsPublicKey();
        this.eqsSecretKey = eqsPublicSecretKey.getEqsSecretKey();
        this.vrsKey = vrsKey;
        this.vrsKeyByte = new byte[this.vrsKey.size()][];
        for(int i=0;i<this.vrsKey.size();i++){
            this.vrsKeyByte[i]=this.vrsKey.get(i).toBytes();
        }
    }
    public void getLen( Map<String, Long> detailSize){
        long len = vrsKey.get(1).toBytes().length;
        long len1 = eqsSecretKey.getLen();

        detailSize.put("sigKeySize_VRS",len);
        detailSize.put("sigKeySize_EQS",len1);
        detailSize.put("sigKeySize",len1+len);

    }
}
