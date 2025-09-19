package p3s.pch.abe.Parameters;

import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public class SecretKey_FAME implements Serializable {
    transient ArrayList<Element> SK0 ;
    byte[][] SK0_byte;
    transient Map<String, ArrayList<Element>> SK_S ;
    List<byte[]> SK_S_byte;
    transient ArrayList<Element> SKp;
    byte[][] SKp_byte;

    public ArrayList<Element> getSK0() {
        return SK0;
    }

    public Map<String, ArrayList<Element>> getSK_S() {
        return SK_S;
    }

    public ArrayList<Element> getSKp() {
        return SKp;
    }

    public SecretKey_FAME(ArrayList<Element> SK0, Map<String, ArrayList<Element>> SK_S, ArrayList<Element> SKp) {
        this.SK0 = SK0;
        this.SK0_byte = new byte[this.SK0.size()][];
        for(int i=0;i<this.SK0.size();i++){
            this.SK0_byte[i] = this.SK0.get(i).toBytes();
        }
        this.SK_S = SK_S;
        this.SK_S_byte = new ArrayList<>();
        for(String attr:this.SK_S.keySet()){
            for(int j=0;j<this.SK_S.get(attr).size();j++){
                SK_S_byte.add(this.SK_S.get(attr).get(j).toBytes())  ;
            }
        }

        this.SKp = SKp;
        this.SKp_byte = new byte[this.SKp.size()][];
        for(int i=0;i<this.SKp.size();i++){
            this.SKp_byte[i] = this.SKp.get(i).toBytes();
        }
    }
}
