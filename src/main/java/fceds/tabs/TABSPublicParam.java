package fceds.tabs;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import fceds.tabs.automorphicSignature.AUTPublicKey;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import fceds.tabs.automorphicSignature.AUTPublicParam;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class TABSPublicParam {
    transient public Pairing pairing;
//    public Field G2;
//    public Field G1;
//    public Field Gt;
//    public Field Zr;
//    public Field H1;
//    public Field H2;
    transient private Element g;
    private Element g1;
    transient private Element h;
    private Element h1;
    private Element w;
    private AUTPublicKey autPublicKey;
    private String [] universeAttrs;
    private AUTPublicParam autPublicParam;
    public int getLen(){
        int len = g1.toBytes().length+h1.toBytes().length+w.toBytes().length;
        len+=autPublicParam.getLen();
        return len;
    }
}
