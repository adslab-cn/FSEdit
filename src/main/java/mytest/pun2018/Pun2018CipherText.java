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
public class Pun2018CipherText implements Serializable {
    public Element C0;
    public Element C1;
    public Map<String, Element> C2s;
    public Map<String, Element> C3s;

    //    public transient Element message;
    public Integer getBytesLen() {
        Integer len = 0;
        len += this.C0.toBytes().length;
        len += this.C1.toBytes().length;
        Collection<Element> c = this.C2s.values();
        for (Element tmp : c) {
            len += tmp.toBytes().length;
        }
        Collection<Element> c1 = this.C3s.values();
        for (Element tmp : c1) {
            len += tmp.toBytes().length;
        }
        return len;
    }

}
