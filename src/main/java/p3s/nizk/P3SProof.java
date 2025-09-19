package p3s.nizk;

import it.unisa.dia.gas.jpbc.Element;
import p3s.CSEnc.CipherText_CS;
import java.io.Serializable;
import java.util.HashMap;
import java.util.Map;

public class P3SProof implements Serializable {
    transient  Map<String,Element> pi_1;
    byte[][] pi_1Byte;
    transient  Map<String,Element> pi_3;
    byte[][] pi_3Byte;
    public P3SProof(Map<String,Element> pi_1,  Map<String,Element> pi_3){
        this.pi_1 = new HashMap<>();
        this.pi_1.putAll(pi_1);
        this.pi_1Byte  = new byte[this.pi_1.size()][];
        int i=0;
        for(String key:this.pi_1.keySet()){
            this.pi_1Byte[i++] =  this.pi_1.get(key).toBytes();
        }
       if(pi_3!=null){
           this.pi_3 = new HashMap<>();
           this.pi_3.putAll(pi_3);
           i=0;
           this.pi_3Byte  = new byte[this.pi_3.size()][];
           for(String key:this.pi_3.keySet()){
               this.pi_3Byte[i++] = this.pi_3.get(key).toBytes();
           }
       }
    }


    public Map<String, Element> getPi_1() {
        return pi_1;
    }

    public Map<String, Element> getPi_3() {
        return pi_3;
    }

    public void setPi_1(Map<String, Element> pi_1) {
        this.pi_1 = pi_1;
        this.pi_1.putAll(pi_1);
        this.pi_1Byte  = new byte[this.pi_1.size()][];
        int i=0;
        for(String key:this.pi_1.keySet()){
            this.pi_1Byte[i++] =  this.pi_1.get(key).toBytes();
        }
    }

    public void setPi_3(Map<String, Element> pi_3) {
        this.pi_3 = pi_3;
        int i=0;
        if(pi_3!=null){
            this.pi_3 = new HashMap<>();
            this.pi_3.putAll(pi_3);
            this.pi_3Byte  = new byte[this.pi_3.size()][];
            for(String key:this.pi_3.keySet()){
                this.pi_3Byte[i++] = this.pi_3.get(key).toBytes();
            }
        }
    }
}
