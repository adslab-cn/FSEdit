package mytest.sp_absc.PABS;

import it.unisa.dia.gas.jpbc.Element;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;

@Getter
@Setter
public class PABSSignature implements Serializable {
    String policy;
    int phi;
    transient Element T1;
    byte[] byteT1;
    transient Element T2;
    byte[] byteT2;
    transient Element Y1;
    byte[] byteY1;
    transient Element Y2;
    byte[] byteY2;
    transient Element[] Wi;
    byte[][] byteWi;
    transient Element[] Zj;
    byte[][] byteZj;
    transient Element[] attr;
    public PABSSignature(String policy, int phi, Element T1, Element T2, Element Y1, Element Y2, Element[] Wi, Element[] Zj,Element[] attr){
        this.policy = policy;
        this.phi = phi;
        this.T1 = T1;
        this.byteT1 = this.T1.toBytes();
        this.T2 = T2;
        this.byteT2 = this.T2.toBytes();
        this.Y1 = Y1;
        this.byteY1 = this.Y1.toBytes();
        this.Y2 = Y2;
        this.byteY2 = this.Y2.toBytes();
        this.Wi = Wi;
        this.byteWi = new byte[this.Wi.length][];
        for(int i =0;i<this.Wi.length;i++){
            this.byteWi[i] = this.Wi[i].toBytes();
        }
        this.Zj = Zj;
        this.byteZj = new byte[this.Zj.length][];
        for(int i =0;i<this.Zj.length;i++){
            this.byteZj[i] = this.Zj[i].toBytes();
        }
        this.attr = attr;
    }
}
