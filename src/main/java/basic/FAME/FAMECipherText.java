package basic.FAME;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;
import java.util.Map;

@AllArgsConstructor
@Getter
@Setter
public class FAMECipherText implements Serializable {
    transient Element[] ct0;
    byte[][] ct0Byte;
    transient Element ct_p;
    byte[] ct_pByte;
    transient Map<String, Element[]> ct_il;
    byte[][][] ct_ilByte;

    transient Element msg;
    transient String policy;
    transient Element h_cca;
    byte[] aesBuf;
    public FAMECipherText(Element[] ct0,Element ct_p,Map<String, Element[]> ct_il){
        this.ct0 = ct0;
        this.ct0Byte = new byte[this.ct0.length][];
        for(int i=0;i<this.ct0.length;i++){
            this.ct0Byte[i] = this.ct0[i].toBytes();
        }
        this.ct_p = ct_p;
        this.ct_pByte = this.ct_p.toBytes();
        this.ct_il = ct_il;
        this.ct_ilByte = new byte[this.ct_il.size()][3][];
        int num=0;
        for(String attr:this.ct_il.keySet()){
            for(int j=0;j<2;j++){
                this.ct_ilByte[num][j] = this.ct_il.get(attr)[j].toBytes();
            }
            num++;
        }
    }

}
