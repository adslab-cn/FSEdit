package mytest.sp_absc.PABS;

import it.unisa.dia.gas.jpbc.Element;
import lombok.Getter;
import lombok.Setter;
import java.io.Serializable;
import java.util.BitSet;

@Setter
@Getter
public class PABSAtrrKey implements Serializable {
    transient Element X0;
    byte[] byteX0;
    transient Element X1;
    byte[] byteX1;
    transient Element[][] X2;
    byte[][][] byteX2;
    transient Element[] Ki;
    byte[][] byteKi;
    BitSet B;

    transient Element attr[];
    transient String attrStr[];

    public PABSAtrrKey(Element X0, Element X1, Element[][] X2, Element[] Ki, BitSet B,Element[] attr,String[] attrStr){
        this.X0 = X0;
        this.byteX0 = this.X0.toBytes();
        this.X1 =X1;
        this.byteX1 = this.X1.toBytes();
        this.X2 = X2;
        this.byteX2 = new byte[this.X2.length][this.X2[0].length][];
        for(int i=0;i<this.X2.length;i++){
            for(int j=0;j<this.X2[0].length;j++){
                this.byteX2[i][j] = this.X2[i][j].toBytes();
            }
        }
        this.Ki =Ki;
        this.byteKi = new byte[this.Ki.length][];
        for(int i=0;i<this.Ki.length;i++){
                this.byteKi[i] = this.Ki[i].toBytes();
        }
        this.B = B;
        this.attr = attr;
        this.attrStr = attrStr;
    }

}
