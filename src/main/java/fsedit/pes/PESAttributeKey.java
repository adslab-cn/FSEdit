package fsedit.pes;

import it.unisa.dia.gas.jpbc.Element;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;
import java.util.BitSet;
import java.util.Map;

@Getter
@Setter
public class PESAttributeKey implements Serializable {
    transient String[] S;
    transient Element D;
    byte[] byteD;
    transient Element D0;
    byte[] byteD0;
    transient Element K0;
    byte[] byteK0;
    transient Map<String,Element> Dx;
    byte[][] byteDx;
    transient Element[] Ki;
    byte[][]byteKi;
    BitSet B;
    transient Element K;//for trace
    byte[]byteK;
    public PESAttributeKey(String[] S,Element D,Element D0,Element K,Element K0,Map<String,Element> Dx,Element[] Ki,BitSet B){
        this.S = S;
        this.D = D;
        this.byteD = this.D.toBytes();
        this.D0 = D0;
        this.byteD0=this.D0.toBytes();
        this.K = K;
        this.byteK=this.K.toBytes();
        this.K0 = K0;
        this.byteK0=this.K0.toBytes();
        this.Dx = Dx;
        this.byteDx = new byte[this.Dx.size()][];
        int j=0;
        for(String x:this.Dx.keySet()){
            this.byteDx[j++]=this.Dx.get(x).toBytes();
        }
        this.Ki = Ki;
        this.byteKi = new byte[this.Ki.length][];
        for(int i=0;i<this.Ki.length;i++){
            this.byteKi[i] = this.Ki[i].toBytes();
        }
        this.B  =B;
    }


    //used for CES
    public PESAttributeKey(String[] S,Element D,Element K0,Map<String,Element> Dx){
        this.S = S;
        this.D = D;
        this.byteD = this.D.toBytes();
        this.K0 = K0;
        this.byteK0=this.K0.toBytes();
        this.Dx = Dx;
        this.byteDx = new byte[this.Dx.size()][];
        int j=0;
        for(String x:this.Dx.keySet()){
            this.byteDx[j++]=this.Dx.get(x).toBytes();
        }
    }

    public void getLen(Map<String, Long> detailLen){
        long len = this.B.toByteArray().length;
        for(int i=0;i<this.Ki.length;i++){
            if(this.Ki[i]!=null){
                len+=this.Ki[i].toBytes().length;
            }
        }
        detailLen.put("BloomFilterSize",len);

        long len1 = this.D.toBytes().length+this.D0.toBytes().length+this.K0.toBytes().length+this.K.toBytes().length;
        for(String x:this.Dx.keySet()){
            len1+=this.Dx.get(x).toBytes().length;
        }
        detailLen.put("ABEKeySize",len1);
        detailLen.put("KeySize",len+len1);
    }

}
