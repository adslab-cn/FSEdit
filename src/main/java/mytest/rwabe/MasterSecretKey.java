package mytest.rwabe;

import it.unisa.dia.gas.jpbc.Element;

public class MasterSecretKey {
    private Element alpha;
    public MasterSecretKey(Element alpha){
        this.alpha = alpha;
    }

    public Element getAlpha() {
        return alpha;
    }
}
