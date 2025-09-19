package fceds.tabs.NIZK;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

public class NIZK {
    public Pairing curveParams;
    public Field G;
    public Field Gt;
    public Field Zr;
    public Element h;
    public Element[] gi = new Element[5];//用于Kid签名
    public Element[][] γij = new Element[5][5];//用于Kid签名  Γ
//    public Element gi1;//Kid
//    public Element γij1;//Kid
    public Element tT;

    public void setup() {
        curveParams = PairingFactory.getPairing("a.properties");
        G = curveParams.getG1();
        Gt = curveParams.getGT();
        Zr = curveParams.getZr();
        gi = new Element[5];
        γij = new Element[5][5];
        for(int i=0;i<5; i++){
            gi[i] = G.newRandomElement();
            for(int j =0;j<5;j++){
                γij[i][j] = Zr.newRandomElement();
            }
        }
//        gi1 = G.newRandomElement();
//        γij1 = Zr.newRandomElement();
        tT = Gt.newRandomElement();
        h = G.newRandomElement();
    }

    public Element[] commitmentGen(Element[] secret,Element[] key) {
        Element[] res = new Element[secret.length];
        for(int i=0;i<secret.length;i++){
            res[i] = secret[i].duplicate().mul(h.duplicate().powZn(key[i]));
        }
        Vector x = new Vector(gi);
        return res;
    }

    public void verify() {

    }


}
