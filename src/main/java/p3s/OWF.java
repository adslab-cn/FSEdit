package p3s;

import it.unisa.dia.gas.jpbc.Element;

public class OWF {
    public static Element drawX(Params params){
        Element x = params.curveParams.getZr().newRandomElement().getImmutable();
        return x ;
    }
    public static Element getY(Params params, Element x){
        Element g = params.g;
        Element y = g.duplicate().powZn(x).getImmutable();
        return y;
    }
}
