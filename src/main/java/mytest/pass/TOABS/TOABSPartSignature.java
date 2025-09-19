package mytest.pass.TOABS;

import it.unisa.dia.gas.jpbc.Element;

import java.util.Map;


public class TOABSPartSignature {
    Element sigma_0;
    Map<String, Element> sigma_i;
    TOABSPartSignature(Element sigma_0,Map<String, Element> sigma_i){
        this.sigma_0 = sigma_0;
        this.sigma_i = sigma_i;
    }
    public Element getSigma_0() {
        return sigma_0;
    }

    public void setSigma_0(Element sigma_0) {
        this.sigma_0 = sigma_0;
    }

    public Map<String, Element> getSigma_i() {
        return sigma_i;
    }

    public void setSigma_i(Map<String, Element> sigma_i) {
        this.sigma_i = sigma_i;
    }
}
