package basic.FAME;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;
import java.util.Map;

@Getter
@AllArgsConstructor
public class FAMEAttrSecretKey implements Serializable {
    transient Element[] sk0;
    byte[][] sk0Byte;
    transient Map<String,Element[]> sk_yt;
    byte[][][] sk_ytByte;
    transient Element[] sk_tp;
    byte[][] sk_tpByte;
    transient String[] attrs;
    public FAMEAttrSecretKey(Element[] sk0,Map<String,Element[]> sk_yt,Element[] sk_tp,String[] attrs ){
        this.sk0 = sk0;
        this.sk0Byte = new byte[this.sk0.length][];
        for(int i=0;i<this.sk0.length;i++){
            this.sk0Byte[i] = this.sk0[i].toBytes();
        }
        this.sk_yt = sk_yt;
        this.sk_ytByte = new byte[this.sk_yt.size()][2][];
        int num=0;
        for(String attr:this.sk_yt.keySet()){
            for(int j=0;j<2;j++){
                this.sk_ytByte[num][j] = this.sk_yt.get(attr)[j].toBytes();
            }
            num++;
        }
        this.sk_tp = sk_tp;
        this.sk_tpByte = new byte[this.sk_tp.length][];
        for(int i=0;i<this.sk_tp.length;i++){
            this.sk_tpByte[i] = this.sk_tp[i].toBytes();
        }
        this.attrs =attrs;
    }

}
