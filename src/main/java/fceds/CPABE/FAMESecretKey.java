package fceds.CPABE;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class FAMESecretKey implements Serializable {
    private transient ArrayList<Element> K_0;
    byte[][] K_0Byte;
    private transient Map<String, ArrayList<Element>> K;
    List<byte[]> KByte;
    private transient ArrayList<Element> Kp;
    byte[][] KpByte;

    public FAMESecretKey(ArrayList<Element> K_0,Map<String, ArrayList<Element>> K,ArrayList<Element> Kp){
        this.K_0 = K_0;
        this.K_0Byte = new byte[this.K_0.size()][];
        for(int i=0;i<this.K_0.size();i++){
            this.K_0Byte[i] = this.K_0.get(i).toBytes();
        }
        this.K = K;
        this.KByte = new ArrayList<>();
        for(String attr: this.K.keySet()){
            for(int i=0;i<this.K.get(attr).size();i++){
                byte[] tmp= this.K.get(attr).get(i).toBytes();
                this.KByte.add(tmp);
            }
        }
        this.Kp = Kp;
        this.KpByte = new byte[this.Kp.size()][];
        for(int i=0;i<this.Kp.size();i++){
            this.KpByte[i] = this.Kp.get(i).toBytes();
        }
    }
}
