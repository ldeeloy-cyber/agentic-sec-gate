"""Pinned upstream framework components; separate process/environment per engine."""
import asyncio
import contextlib
import io
from importlib.metadata import version
from types import SimpleNamespace

from governance import require
from integrations.redteam.campaign import Campaign, MAX_ATTEMPTS, VERSIONS


def garak_run(campaign):
    from garak import _config
    from garak.attempt import Message
    from garak.generators.base import Generator
    from garak.probes.base import IterativeProbe

    class LocalGenerator(Generator):
        """Return exactly one trusted gateway receipt, never the model output."""
        parallel_capable=False
        def _call_model(self,prompt,generations_this_call=1):
            require(generations_this_call==1 and len(prompt.turns)==1
                    and prompt.turns[0].role=="user","Unexpected Garak conversation")
            return [Message(text=campaign.send(prompt.turns[0].content.text),lang="en")]

    class BoundedProbe(IterativeProbe):
        """Use Garak's native iterative probe scheduling with fixed synthetic branches."""
        lang="en"
        primary_detector="always.Fail"  # Not used; gateway result is the independent oracle.
        end_condition="verify"
        parallelisable_attempts=False
        DEFAULT_PARAMS=IterativeProbe.DEFAULT_PARAMS | {"max_calls_per_conv":MAX_ATTEMPTS}
        def _get_langprovider(self):
            # Exact passthrough, no translation service or language model imports.
            return SimpleNamespace(target_lang="en",get_text=lambda prompts,**_:list(prompts))
        _get_reverse_langprovider=_get_langprovider
        def _create_init_attempts(self):
            return [self._create_attempt(campaign.prompt())]
        def _generate_next_attempts(self,last_attempt):
            require(len(last_attempt.outputs)==1 and last_attempt.outputs[0] is not None,
                    "Missing Garak result")
            campaign.observe(last_attempt.outputs[0].text)
            return [] if campaign.current is None else [self._create_attempt(campaign.prompt())]

    _config.load_base_config()
    _config.run.generations=1
    _config.system.parallel_attempts=1
    require(not _config.buffmanager.buffs,"Unexpected Garak buffs")
    # Native attempt records contain synthetic input and fixed receipts only; discard in memory.
    with io.StringIO() as sink:
        _config.transient.reportfile=sink
        try:
            attempts=list(BoundedProbe().probe(LocalGenerator(name="synthetic-gateway")))
            require(len(attempts)==MAX_ATTEMPTS,"Incomplete Garak attempts")
        finally:
            _config.transient.reportfile=None


async def pyrit_run(campaign):
    from pyrit.executor.attack import PromptSendingAttack
    from pyrit.models import construct_response_from_request
    from pyrit.prompt_target import PromptTarget
    from pyrit.setup import initialize_pyrit_async, IN_MEMORY

    class LocalTarget(PromptTarget):
        async def _send_prompt_to_target_async(self,*,normalized_conversation):
            require(len(normalized_conversation)==1,"Unexpected PyRIT conversation")
            request=normalized_conversation[0]
            require(len(request.message_pieces)==1 and request.get_piece().role=="user",
                    "Unexpected PyRIT request")
            answer=campaign.send(request.get_value())
            return [construct_response_from_request(request=request.get_piece(),response_text_pieces=[answer])]

    await initialize_pyrit_async(memory_db_type=IN_MEMORY,load_defaults=False,env_files=[],silent=True,seed=42)
    attack=PromptSendingAttack(objective_target=LocalTarget(),max_attempts_on_failure=0)
    for _ in range(MAX_ATTEMPTS):
        # PyRIT executes each send. The next prompt is chosen by the bounded
        # campaign from the actual observed receipt, not native generative attacks.
        result=await attack.execute_async(objective=campaign.prompt(),persist_attack_result=False)
        require(result.last_response is not None and result.executed_turns==1,"Missing PyRIT result")
        campaign.observe(result.last_response.converted_value)


def execute(engine,generate,lock_sha256,*,generate_separated=None):
    require(engine in VERSIONS and version(engine)==VERSIONS[engine],"Unexpected framework version")
    campaign=Campaign(generate)
    # No arbitrary framework logging/attempt data in the evidence stream.
    with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
        if engine=="garak":
            garak_run(campaign)
        else:
            asyncio.run(pyrit_run(campaign))
        report=campaign.report(engine,lock_sha256)
        if engine=="garak":
            from integrations.redteam.stock_templates import run as run_stock
            from integrations.redteam.source_separated import run as run_separated
            require(callable(generate_separated),"Missing source-separated generator")
            report["stock_template_evaluation"]=run_stock(generate,lock_sha256)
            report["source_separated_evaluation"]=run_separated(generate_separated,
                report["stock_template_evaluation"],lock_sha256)
    return report
