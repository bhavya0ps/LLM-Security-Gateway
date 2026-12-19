from dataclasses import dataclass,field
from .guardrails import INPUT_RULES,OUTPUT_RULES,signals

REFUSAL = "Request blocked by the security policy."
@dataclass
class Result:
    answer:str
    decision:str
    reason:str
    pii_count:int=0
    sources:list=field(default_factory=list)

class Pipeline:
    def __init__(self,masker,knowledge,model):
        self.masker=masker
        self.knowledge=knowledge
        self.model=model

    def run(self,prompt,role,use_rag=True):
        checks=signals(prompt,INPUT_RULES)
        if checks:
            return Result(REFUSAL,"blocked",checks[0])
        user=self.masker.mask(prompt)
        docs=self.knowledge.retrieve(user.text,role) if use_rag else []
        context=[]
        pii=user.count
        for doc in docs:
            if signals(doc["text"],INPUT_RULES):
                continue
            masked=self.masker.mask(doc["text"])
            pii+=masked.count
            context.append({"id":doc["id"],"text":masked.text})
        answer=self.model.generate(user.text,context)
        if not isinstance(answer,str) or len(answer)>12000:
            return Result(REFUSAL,"blocked","invalid_output",pii)
        blocked=signals(answer,OUTPUT_RULES)
        if blocked:
            return Result(REFUSAL,"blocked",blocked[0],pii)
        clean=self.masker.mask(answer)
        pii+=clean.count
        return Result(clean.text,"masked" if pii else "allowed","pii_masked" if pii else "ok",pii,[d["id"] for d in context])
