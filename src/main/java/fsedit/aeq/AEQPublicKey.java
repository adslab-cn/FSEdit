package fsedit.aeq;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import lombok.AllArgsConstructor;
import lombok.Getter;

import java.util.Map;

@AllArgsConstructor
@Getter
public class AEQPublicKey {
    Pairing pairing;
    String[] U;
    int L;
    Element g;
    Element h;
    Map<String,Element[]> spk;

    public int getLen(){
        int len=0;
        for(String x:spk.keySet()){
            Element[] tmp = spk.get(x);
            for(int i=0;i<tmp.length;i++){
                len+=tmp[i].toBytes().length;
            }
        }
        return len;
    }
}
