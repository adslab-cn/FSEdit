package basic.FAME;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;

@Getter
@AllArgsConstructor
public class FAMEPublicKey {
    Element h;
    Element[] h_a;
    Element[] T;

    public int getLen(){
        int len = h.toBytes().length;
        for(int i=0;i<h_a.length;i++){
            len+=h_a[i].toBytes().length;
        }
        for (int i=0;i<T.length;i++){
            len+=T[i].toBytes().length;
        }
        return len;
    }
}
