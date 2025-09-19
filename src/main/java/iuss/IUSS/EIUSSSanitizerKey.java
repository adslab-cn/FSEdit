package iuss.IUSS;

import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;
import java.util.List;
import java.util.Map;

/**
 * 净化器公私钥
 */
public class EIUSSSanitizerKey implements Serializable {
    private transient List<Element> pkeKey;//pke公私钥
    byte[][] pkeKeyByte;
    private transient List<Element> vrsKey;//vrs公私钥
    byte[][] vrsKeyByte;

    public List<Element> getPkeKey() {
        return pkeKey;
    }

    public List<Element> getVrsKey() {
        return vrsKey;
    }

    public EIUSSSanitizerKey(List<Element> pkeKey, List<Element> vrsKey){//方案1
        this.pkeKey = pkeKey;
        this.pkeKeyByte = new byte[this.pkeKey.size()][];
        for(int i=0;i<this.pkeKey.size();i++){
            this.pkeKeyByte[i] = this.pkeKey.get(i).toBytes();
        }
        this.vrsKey = vrsKey;
        this.vrsKeyByte =new byte[this.vrsKey.size()][];
        for(int i=0;i<this.vrsKey.size();i++){
            this.vrsKeyByte[i] = this.vrsKey.get(i).toBytes();
        }
    }

    public void getLen( Map<String, Long> detailSize){
        long len = vrsKey.get(1).toBytes().length;
        long len1 = pkeKey.get(1).toBytes().length;
        detailSize.put("sanKeySize_VRS",len);
        detailSize.put("sanKeySize_PKE",len1);
        detailSize.put("sanKeySize",len1+len);
    }

}
