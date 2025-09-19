package fsedit.pes;

import basic.access.AccessControlParameter;
import it.unisa.dia.gas.jpbc.Element;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.Serializable;
import java.util.Map;

@Getter
@Setter
@NoArgsConstructor
public class PESSignature implements Serializable {
    transient AccessControlParameter accessControlParameter;
    transient String M;
    int elpson;
    transient Element X;
    byte[] byteX;
    transient Element Y;
    byte[] byteY;
    transient Element Z;
    byte[] byteZ;
    transient Element X0;
    byte[] byteX0;
    transient Element Y0;
    byte[] byteY0;
    transient Element Z0;
    byte[] byteZ0;
    transient Map<String, Element> Xi;
    byte[][] byteXi;
    transient Map<String, Element> Yi;
    byte[][] byteYi;
    transient Map<String, Element> Zi;
    byte[][] byteZi;
    transient Map<String, Element> tds;// for trace
    byte[][] byteTds;
    public PESSignature(String M, int elpson, Element X, Element Y, Element Z, Element X0, Element Y0, Element Z0,
                        Map<String, Element> Xi, Map<String, Element> Yi, Map<String, Element> Zi, Map<String, Element> tds){
       this.M=M;
       this.elpson =elpson;
        this.X = X;
        this.byteX = this.X.toBytes();
        this.Y = Y;
        this.byteY = this.Y.toBytes();
        this.Z = Z;
        this.byteZ = this.Z.toBytes();
        this.X0 = X0;
        this.byteX0 = this.X0.toBytes();
        this.Y0 = Y0;
        this.byteY0 = this.Y0.toBytes();
        this.Z0 = Z0;
        this.byteZ0 = this.Z0.toBytes();
        this.Xi = Xi;
        this.byteXi = new byte[this.Xi.size()][];
        int j=0;
        for(String x:this.Xi.keySet()){
            this.byteXi[j++]=this.Xi.get(x).toBytes();
        }
        this.Yi = Yi;
        this.byteYi = new byte[this.Yi.size()][];
        j=0;
        for(String x:this.Yi.keySet()){
            this.byteYi[j++]=this.Yi.get(x).toBytes();
        }
        this.Zi = Zi;
        this.byteZi = new byte[this.Zi.size()][];
        j=0;
        for(String x:this.Zi.keySet()){
            this.byteZi[j++]=this.Zi.get(x).toBytes();
        }

        this.tds = tds;
        this.byteTds = new byte[this.tds.size()][];
        j=0;
        for(String x:this.tds.keySet()){
            this.byteTds[j++]=this.tds.get(x).toBytes();
        }
    }
//used for CES
    public PESSignature(String M,   Element Y, Element Z, Element Y0, Map<String, Element> Yi, Map<String, Element> Zi){
        this.M=M;
        this.Y = Y;
        this.byteY = this.Y.toBytes();
        this.Z = Z;
        this.byteZ = this.Z.toBytes();
        this.Y0 = Y0;
        this.byteY0 = this.Y0.toBytes();
        this.Yi = Yi;
        this.byteYi = new byte[this.Yi.size()][];
        int j=0;
        for(String x:this.Yi.keySet()){
            this.byteYi[j++]=this.Yi.get(x).toBytes();
        }
        this.Zi = Zi;
        this.byteZi = new byte[this.Zi.size()][];
        j=0;
        for(String x:this.Zi.keySet()){
            this.byteZi[j++]=this.Zi.get(x).toBytes();
        }

    }
}
