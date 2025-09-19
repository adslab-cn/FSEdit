package mytest.pun2018;


import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.Serializable;
import java.util.Collection;
import java.util.Map;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class Pun2018UserKey implements Serializable {
    private Element sk_D;
    private Map<String, Element> sk_D1s;
    private Map<String, Element> sk_D2s;
    private Map<String, Pun2018PunctureKey> punctureKey;

    private transient String[] userAttrs;

    public Integer getBytesLen() {
        Integer len = 0;
        len += this.sk_D.toBytes().length;
        Collection<Element> c = this.sk_D1s.values();
        for (Element tmp : c) {
            len += tmp.toBytes().length;
        }
        Collection<Element> c1 = this.sk_D2s.values();
        for (Element tmp : c1) {
            len += tmp.toBytes().length;
        }
        for(int i=0;i<this.punctureKey.size();i++){
            len += this.punctureKey.get(String.valueOf(i)).getBytesLen();
        }
        return len;
    }
}