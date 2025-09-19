package p3s;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

public class Params  {
    public static final int SecurityParameter_K = 2048 ;
    public static final int DLIN = 2 ;//
    public static final Integer m=1;
    public static final Integer n=1;
    public Pairing curveParams ;
    public Element g;
    public Element h;

    public Params(String parametersPath) {
        this.curveParams = PairingFactory.getPairing(parametersPath) ;
        this.g=curveParams.getG1().newRandomElement().getImmutable();
        this.h=curveParams.getG2().newRandomElement().getImmutable();
    }
}
