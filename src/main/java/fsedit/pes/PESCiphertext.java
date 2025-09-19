package fsedit.pes;

import basic.access.AccessControlParameter;
import it.unisa.dia.gas.jpbc.Element;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;
import java.util.Map;

@Getter
@Setter
public class PESCiphertext implements Serializable {
    transient AccessControlParameter accessControlParameter;
    transient Element m;
    transient String policy;
    transient Element C;
    byte[] byteC;
    transient Element C0;
    byte[] byteC0;
    transient Map<String, Element> Ci;
    byte[][]byteCi;
    transient Element Cp;
    byte[] byteCp;
    public PESCiphertext(Element m,String policy, Element C, Element C0, Map<String, Element> Ci, Element Cp){
        this.m=m;
        this.policy = policy;
        this.C = C;
        this.byteC = this.C.toBytes();
        this.C0 = C0;
        this.byteC0=this.C0.toBytes();
        this.Ci = Ci;
        this.byteCi = new byte[this.Ci.size()][];
        int j=0;
        for(String x:this.Ci.keySet()){
            this.byteCi[j++]=this.Ci.get(x).toBytes();
        }
        this.Cp = Cp;
        this.byteCp=this.Cp.toBytes();
    }
//used for water CP-ABE
    public PESCiphertext(Element m,String policy, Element C, Element C0, Map<String, Element> Ci){
        this.m=m;
        this.policy = policy;
        this.C = C;
        this.byteC = this.C.toBytes();
        this.C0 = C0;
        this.byteC0=this.C0.toBytes();
        this.Ci = Ci;
        this.byteCi = new byte[this.Ci.size()][];
        int j=0;
        for(String x:this.Ci.keySet()){
            this.byteCi[j++]=this.Ci.get(x).toBytes();
        }
    }
}
